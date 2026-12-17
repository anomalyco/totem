//! Pure functional core for the Lutron Caseta LEAP adapter.
//!
//! Everything here is a total function of its inputs. There is no task runtime, no wall time
//! source, no shared-state primitive, no socket, no filesystem, no randomness and no logging:
//! given the same [`LutronState`] and the same [`LutronInput`], [`reduce`] always returns the
//! same next [`LutronState`] and the same ordered `Vec<LutronEffect>`.
//!
//! The imperative shell in `crate::adapter` owns every effect. It performs the mounts, emits
//! the facts, sends the LEAP frames and answers the Requests that this module describes, and it
//! holds no second copy of the topology model.
//!
//! Every map is ordered (`BTreeMap`), so effect order is a deterministic function of input
//! order and replaying a recorded script reproduces it exactly.

use std::collections::BTreeMap;

use wrath_adapter_sdk::{BrightnessState, OccupancyState, SwitchState};

use crate::leap::{
    extract_occupancy_statuses, extract_zone_statuses, href_id, AreasBody, CommuniqueType,
    DevicesBody, LeapMessage, LeapOccupancyGroup, LeapZone, OccupancyGroupsBody, OccupancyStatus,
    ZoneKind, ZoneLevel, ZoneStatus, ZonesBody, PING_URL,
};

/// Maximum number of resources the pure core tracks from one discovery snapshot.
///
/// The cap applies separately to zones and to occupancy groups: the first
/// [`MAX_TRACKED_RESOURCES`] valid entries in input order win and the rest are skipped, so a
/// hostile or broken bridge cannot grow the model without bound.
pub const MAX_TRACKED_RESOURCES: usize = 4096;

/// Maximum byte length of a bridge-supplied zone or occupancy-group id.
pub const MAX_ID_LEN: usize = 128;

/// Maximum number of characters kept from a bridge-supplied area or zone name before slugging.
pub const MAX_NAME_LEN: usize = 128;

/// Maximum number of characters [`sanitize_bridge_text`] keeps.
pub const MAX_SANITIZED_TEXT_CHARS: usize = 256;

/// Canonical Wrath path for a discovered LEAP zone id.
pub fn zone_path(owned_prefix: &str, zone_id: &str) -> String {
    format!("{}/zone/{zone_id}", owned_prefix.trim_end_matches('/'))
}

/// Canonical Wrath path for a discovered LEAP occupancy group id.
pub fn occupancy_path(owned_prefix: &str, group_id: &str) -> String {
    format!(
        "{}/occupancy/{group_id}",
        owned_prefix.trim_end_matches('/')
    )
}

/// Lower-cases ASCII alphanumerics and collapses every other run of characters into one `_`.
///
/// Leading separators are suppressed and a trailing `_` is stripped, so an all-separator name
/// slugs to the empty string.
pub fn slugify_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

/// Removes control characters (including newlines and ANSI escape sequences) from
/// bridge-supplied text and truncates the result to [`MAX_SANITIZED_TEXT_CHARS`] characters.
///
/// Every bridge-supplied string that reaches an error message, a bus event or a log line goes
/// through this function, so a hostile bridge cannot inject line breaks, terminal escape
/// sequences or megabytes of text into Wrath's own output.
pub fn sanitize_bridge_text(raw: &str) -> String {
    let mut out = String::new();
    let mut kept = 0usize;
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            // Drop a whole ANSI escape sequence: ESC, an optional `[`, then parameter and
            // intermediate bytes up to and including the final byte in 0x40..=0x7e.
            let mut in_csi = false;
            for next in chars.by_ref() {
                if next == '[' && !in_csi {
                    in_csi = true;
                    continue;
                }
                if in_csi {
                    if matches!(next, '\u{40}'..='\u{7e}') {
                        break;
                    }
                } else {
                    break;
                }
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
        kept = kept.saturating_add(1);
        if kept >= MAX_SANITIZED_TEXT_CHARS {
            break;
        }
    }
    out
}

/// Whether a bridge-supplied zone or occupancy-group id may be tracked.
///
/// An id is valid only when it is non-empty, at most [`MAX_ID_LEN`] bytes long, built solely
/// from ASCII alphanumerics, `.`, `_` and `-`, and is neither `.` nor `..`. That is exactly the
/// segment alphabet a Wrath path accepts, so an accepted id can never produce a path the core
/// would refuse.
fn is_valid_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_ID_LEN {
        return false;
    }
    if id == "." || id == ".." {
        return false;
    }
    id.chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

/// Truncates a bridge-supplied name to [`MAX_NAME_LEN`] characters.
fn truncate_name(raw: &str) -> &str {
    match raw.char_indices().nth(MAX_NAME_LEN) {
        Some((index, _)) => raw.get(..index).unwrap_or(raw),
        None => raw,
    }
}

/// Pure LEAP frame decoding, shared by push frames and command replies.
pub fn decode_leap_frame(raw: &serde_json::Value) -> Result<LeapMessage, serde_json::Error> {
    serde_json::from_value(raw.clone())
}

/// A zone resolved from LEAP discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedZone {
    zone_id: String,
    kind: ZoneKind,
    path: String,
}

/// An occupancy group resolved from LEAP discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedOccupancy {
    group_id: String,
    path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MountedId {
    Zone(String),
    Occupancy(String),
}

/// A snapshot owns a single path namespace for both kinds of resource.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct LutronTopology {
    zones_by_id: BTreeMap<String, ResolvedZone>,
    occupancy_by_id: BTreeMap<String, ResolvedOccupancy>,
    by_path: BTreeMap<String, MountedId>,
}

impl LutronTopology {
    fn mount_zone(&mut self, zone: ResolvedZone) -> bool {
        if self.zones_by_id.len() >= MAX_TRACKED_RESOURCES
            || self.zones_by_id.contains_key(&zone.zone_id)
            || self.by_path.contains_key(&zone.path)
        {
            return false;
        }
        self.by_path
            .insert(zone.path.clone(), MountedId::Zone(zone.zone_id.clone()));
        self.zones_by_id.insert(zone.zone_id.clone(), zone);
        true
    }

    fn mount_group(&mut self, group: ResolvedOccupancy) -> bool {
        if self.occupancy_by_id.len() >= MAX_TRACKED_RESOURCES
            || self.occupancy_by_id.contains_key(&group.group_id)
            || self.by_path.contains_key(&group.path)
        {
            return false;
        }
        self.by_path.insert(
            group.path.clone(),
            MountedId::Occupancy(group.group_id.clone()),
        );
        self.occupancy_by_id.insert(group.group_id.clone(), group);
        true
    }

    fn zone_at(&self, path: &str) -> Option<&ResolvedZone> {
        match self.by_path.get(path)? {
            MountedId::Zone(id) => self.zones_by_id.get(id),
            MountedId::Occupancy(_) => None,
        }
    }

    fn forget(&mut self, path: &str) {
        match self.by_path.remove(path) {
            Some(MountedId::Zone(id)) => {
                self.zones_by_id.remove(&id);
            }
            Some(MountedId::Occupancy(id)) => {
                self.occupancy_by_id.remove(&id);
            }
            None => {}
        }
    }

    // Preserve the reducer's effect order: zones by path, then groups by id.
    fn paths(&self) -> impl Iterator<Item = &String> {
        self.by_path
            .iter()
            .filter_map(|(path, id)| matches!(id, MountedId::Zone(_)).then_some(path))
            .chain(self.occupancy_by_id.values().map(|group| &group.path))
    }
}

/// The whole topology model plus the path policy it was built with.
///
/// Requests and replies never mutate it; only a [`LutronInput::Topology`] input (which replaces
/// the model wholesale) and a [`LutronInput::Forget`] input (which drops one path after a failed
/// mount) do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LutronState {
    owned_prefix: String,
    friendly_paths: bool,
    topology: LutronTopology,
}

impl LutronState {
    /// Empty topology for `owned_prefix`, mounting friendly `<area>/<name>` paths when asked.
    pub fn new(owned_prefix: impl Into<String>, friendly_paths: bool) -> Self {
        Self {
            owned_prefix: owned_prefix.into(),
            friendly_paths,
            topology: LutronTopology::default(),
        }
    }

    /// The owned prefix paths are built under.
    pub fn owned_prefix(&self) -> &str {
        &self.owned_prefix
    }

    /// Whether friendly `<area>/<name>` paths are in use.
    pub fn friendly_paths(&self) -> bool {
        self.friendly_paths
    }

    /// LEAP zone id mounted at `path`, if any.
    pub fn zone_id_for_path(&self, path: &str) -> Option<&str> {
        self.topology.zone_at(path).map(|zone| zone.zone_id.as_str())
    }

    /// Capability classification recorded for `zone_id`, if it is mounted.
    pub fn zone_kind(&self, zone_id: &str) -> Option<ZoneKind> {
        self.topology.zones_by_id.get(zone_id).map(|zone| zone.kind)
    }

    /// Wrath path `zone_id` is mounted at, if it is mounted.
    pub fn zone_path_for(&self, zone_id: &str) -> Option<&str> {
        self.topology.zones_by_id.get(zone_id).map(|zone| zone.path.as_str())
    }

    /// Wrath path `group_id` is mounted at, if it is mounted.
    pub fn occupancy_path_for(&self, group_id: &str) -> Option<&str> {
        self.topology.occupancy_by_id
            .get(group_id)
            .map(|group| group.path.as_str())
    }

    /// First LEAP occupancy group id mounted at `path`, if any.
    ///
    /// Friendly paths are injective, so at most one group is mounted at any path; this returns
    /// that group id.
    pub fn occupancy_group_for_path(&self, path: &str) -> Option<&str> {
        match self.topology.by_path.get(path)? {
            MountedId::Occupancy(id) => Some(id),
            MountedId::Zone(_) => None,
        }
    }

    /// Number of mounted zones.
    pub fn mounted_zone_count(&self) -> usize {
        self.topology.zones_by_id.len()
    }

    /// Number of mounted occupancy groups.
    pub fn mounted_occupancy_count(&self) -> usize {
        self.topology.occupancy_by_id.len()
    }
}

/// A canonical Wrath schema this adapter mounts or emits, as a pure tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LutronSchema {
    Switch,
    Brightness,
    Occupancy,
}

/// A canonical Wrath fact payload this adapter emits.
#[derive(Debug, Clone, PartialEq)]
pub enum LutronFact {
    Switch(SwitchState),
    Brightness(BrightnessState),
    Occupancy(OccupancyState),
}

/// Everything the shell must echo back so a reply projection needs no state lookup.
#[derive(Debug, Clone, PartialEq)]
pub enum LutronCommand {
    Switch {
        path: String,
        kind: ZoneKind,
        on: bool,
    },
    Brightness {
        path: String,
        leap_level: u8,
    },
}

/// One input to the reducer.
#[derive(Debug, Clone)]
pub enum LutronInput {
    /// A full LEAP discovery snapshot (`/area`, `/device`, `/zone`, `/occupancygroup`).
    Topology {
        areas: AreasBody,
        devices: DevicesBody,
        zones: ZonesBody,
        occupancy_groups: OccupancyGroupsBody,
    },
    /// A `/zone/status` body to project (subscription replies and any other raw body).
    ZoneStatusBody { body: Option<serde_json::Value> },
    /// An `/occupancygroup/status` body to project (subscription replies and any other body).
    OccupancyStatusBody { body: Option<serde_json::Value> },
    /// A decoded unsolicited LEAP push frame.
    PushMessage { message: LeapMessage },
    /// An inbound `switch@1` Request.
    SwitchRequest { path: String, on: bool },
    /// An inbound `brightness@1` Request.
    BrightnessRequest { path: String, level: f64 },
    /// The bridge's answer to a [`LutronEffect::SendLeap`].
    CommandReply {
        command: LutronCommand,
        reply: LeapMessage,
    },
    /// Drops every zone or occupancy entry mounted at `path`.
    ///
    /// The shell reduces this when a mount fails, so a Thing the core refused to mount stops
    /// resolving instead of silently accumulating facts nobody can deliver.
    Forget { path: String },
}

/// One effect the shell must perform.
#[derive(Debug, Clone, PartialEq)]
pub enum LutronEffect {
    /// Mount (or re-use) a Thing at `path`.
    MountThing {
        path: String,
        emitted: Vec<LutronSchema>,
        accepted: Vec<LutronSchema>,
    },
    /// Remove a path absent from the new discovery snapshot.
    UnmountThing { path: String },
    /// Emit a fact on the Thing mounted at `path`.
    EmitFact { path: String, fact: LutronFact },
    /// Send a LEAP frame and remember the command so the reply can be projected.
    SendLeap {
        message: LeapMessage,
        command: LutronCommand,
    },
    /// Answer a Request: `fact` is both emitted and returned, `caused_facts` follow it.
    Respond {
        fact: LutronFact,
        caused_facts: Vec<LutronFact>,
    },
    /// Refuse the input; always the only effect produced for that input.
    Rejected { code: String, message: String },
}

/// The in-place reducer the shell drives.
#[derive(Debug, Clone)]
pub struct LutronReducer {
    state: LutronState,
}

impl LutronReducer {
    /// Empty topology for `owned_prefix`.
    pub fn new(owned_prefix: impl Into<String>, friendly_paths: bool) -> Self {
        Self {
            state: LutronState::new(owned_prefix, friendly_paths),
        }
    }

    /// Read-only view of the current topology model.
    pub fn state(&self) -> &LutronState {
        &self.state
    }

    /// Applies `input`, returning the effects to perform in order.
    pub fn reduce(&mut self, input: LutronInput) -> Vec<LutronEffect> {
        reduce_in_place(&mut self.state, input)
    }
}

/// The literal `(LutronState, LutronInput) -> (LutronState, Vec<LutronEffect>)` algebra.
pub fn reduce(state: LutronState, input: LutronInput) -> (LutronState, Vec<LutronEffect>) {
    let mut next = state;
    let effects = reduce_in_place(&mut next, input);
    (next, effects)
}

fn reduce_in_place(state: &mut LutronState, input: LutronInput) -> Vec<LutronEffect> {
    match input {
        LutronInput::Topology {
            areas,
            devices,
            zones,
            occupancy_groups,
        } => apply_topology(state, &areas, &devices, &zones, &occupancy_groups),
        LutronInput::ZoneStatusBody { body } => project_zone_statuses(state, body.as_ref()),
        LutronInput::OccupancyStatusBody { body } => {
            project_occupancy_statuses(state, body.as_ref())
        }
        LutronInput::PushMessage { message } => project_push(state, &message),
        LutronInput::SwitchRequest { path, on } => plan_switch(state, &path, on),
        LutronInput::BrightnessRequest { path, level } => plan_brightness(state, &path, level),
        LutronInput::CommandReply { command, reply } => project_reply(&command, &reply),
        LutronInput::Forget { path } => {
            state.topology.forget(&path);
            Vec::new()
        }
    }
}

fn apply_topology(
    state: &mut LutronState,
    areas: &AreasBody,
    devices: &DevicesBody,
    zones: &ZonesBody,
    occupancy_groups: &OccupancyGroupsBody,
) -> Vec<LutronEffect> {
    let mut effects = Vec::new();

    // A topology input is a full snapshot, so an *empty* snapshot would wipe a populated
    // model. A bridge that answers 2xx with nothing at all (or an empty list while its database
    // is still loading) is reporting a failed sync, not a bridge with no zones: keep the
    // current model and emit nothing, so control keeps working until the next reconnect.
    let incoming_empty = zones.zones.is_empty() && occupancy_groups.occupancy_groups.is_empty();
    if incoming_empty && !state.topology.by_path.is_empty() {
        return effects;
    }

    // Area href -> slug, for every area that is not the bridge's synthetic root.
    let mut area_slug_by_href: BTreeMap<String, String> = BTreeMap::new();
    for area in &areas.areas {
        if area.name.eq_ignore_ascii_case("root") {
            continue;
        }
        area_slug_by_href.insert(
            area.href.clone(),
            slugify_segment(truncate_name(&area.name)),
        );
    }

    // Zone href -> owning area href; a later area wins over an earlier one.
    let mut area_href_by_zone: BTreeMap<String, String> = BTreeMap::new();
    for area in &areas.areas {
        for zone_ref in &area.associated_zones {
            area_href_by_zone.insert(zone_ref.href.clone(), area.href.clone());
        }
    }

    // Zone href -> backing device type, plus a device-declared area when the zone has none yet.
    let mut device_type_by_zone: BTreeMap<String, String> = BTreeMap::new();
    for device in &devices.devices {
        if let Some(device_type) = &device.device_type {
            for zone_ref in &device.local_zones {
                device_type_by_zone.insert(zone_ref.href.clone(), device_type.clone());
            }
        }
        if let Some(area) = &device.associated_area {
            for zone_ref in &device.local_zones {
                area_href_by_zone
                    .entry(zone_ref.href.clone())
                    .or_insert_with(|| area.href.clone());
            }
        }
    }

    let owned_prefix = state.owned_prefix.clone();
    let friendly = state.friendly_paths;

    // A Topology input is a full snapshot, so the next model is built from scratch and swapped
    // in at the end: ids and paths the bridge no longer reports stop resolving.
    let mut next = LutronTopology::default();

    for zone in &zones.zones {
        let Some(zone_id) = href_id(&zone.href) else {
            continue;
        };
        if !is_valid_id(zone_id) {
            continue;
        }
        let kind = ZoneKind::classify(
            zone.control_type.as_deref(),
            device_type_by_zone.get(&zone.href).map(String::as_str),
        );
        let mut path = if friendly {
            friendly_zone_path(
                &owned_prefix,
                zone,
                zone_id,
                &area_slug_by_href,
                &area_href_by_zone,
            )
        } else {
            zone_path(&owned_prefix, zone_id)
        };
        if next.by_path.contains_key(&path) {
            path = zone_path(&owned_prefix, zone_id);
        }
        if !next.mount_zone(ResolvedZone {
            zone_id: zone_id.to_string(),
            kind,
            path: path.clone(),
        }) {
            continue;
        }
        let (emitted, accepted) = match kind {
            ZoneKind::Dimmer => (
                vec![LutronSchema::Switch, LutronSchema::Brightness],
                vec![LutronSchema::Switch, LutronSchema::Brightness],
            ),
            ZoneKind::Switch => (vec![LutronSchema::Switch], vec![LutronSchema::Switch]),
        };
        effects.push(LutronEffect::MountThing {
            path,
            emitted,
            accepted,
        });
    }

    for group in &occupancy_groups.occupancy_groups {
        let Some(group_id) = href_id(&group.href) else {
            continue;
        };
        if !is_valid_id(group_id) {
            continue;
        }
        if friendly && group.associated_sensors.is_empty() {
            continue;
        }
        let mut path =
            friendly_occupancy_path(&owned_prefix, friendly, group, group_id, &area_slug_by_href);
        if next.by_path.contains_key(&path) {
            path = occupancy_path(&owned_prefix, group_id);
        }
        if !next.mount_group(ResolvedOccupancy {
            group_id: group_id.to_string(),
            path: path.clone(),
        }) {
            continue;
        }
        effects.push(LutronEffect::MountThing {
            path,
            emitted: vec![LutronSchema::Occupancy],
            accepted: Vec::new(),
        });
    }

    // Compare paths so a friendly rename retires the old mount and a path
    // still claimed by the new snapshot stays available.
    for path in state.topology.paths() {
        if !next.by_path.contains_key(path) {
            effects.push(LutronEffect::UnmountThing { path: path.clone() });
        }
    }
    state.topology = next;

    effects
}

fn friendly_zone_path(
    owned_prefix: &str,
    zone: &LeapZone,
    zone_id: &str,
    area_slug_by_href: &BTreeMap<String, String>,
    area_href_by_zone: &BTreeMap<String, String>,
) -> String {
    // A zone's own AssociatedArea wins outright: when it names an area that has no slug (the
    // synthetic root), the fallback map is deliberately not consulted.
    let area_slug = zone
        .associated_area
        .as_ref()
        .map(|area| area.href.as_str())
        .or_else(|| area_href_by_zone.get(&zone.href).map(String::as_str))
        .and_then(|href| area_slug_by_href.get(href))
        .filter(|slug| !slug.is_empty());
    let name_slug = slugify_segment(truncate_name(&zone.name));
    let prefix = owned_prefix.trim_end_matches('/');
    match (area_slug, name_slug.is_empty()) {
        (Some(area), false) => format!("{prefix}/{area}/{name_slug}"),
        (None, false) => format!("{prefix}/{name_slug}"),
        _ => zone_path(owned_prefix, zone_id),
    }
}

fn friendly_occupancy_path(
    owned_prefix: &str,
    friendly: bool,
    group: &LeapOccupancyGroup,
    group_id: &str,
    area_slug_by_href: &BTreeMap<String, String>,
) -> String {
    if !friendly {
        return occupancy_path(owned_prefix, group_id);
    }
    let area_slug = group
        .associated_areas
        .first()
        .and_then(|area| area_slug_by_href.get(&area.href))
        .filter(|slug| !slug.is_empty());
    match area_slug {
        Some(area) => format!(
            "{}/{area}/{area}_occupancy",
            owned_prefix.trim_end_matches('/')
        ),
        None => occupancy_path(owned_prefix, group_id),
    }
}

fn project_statuses(state: &LutronState, body: Option<&serde_json::Value>) -> Vec<LutronEffect> {
    let mut effects = project_zone_statuses(state, body);
    effects.extend(project_occupancy_statuses(state, body));
    effects
}

pub(crate) fn project_zone_statuses(
    state: &LutronState,
    body: Option<&serde_json::Value>,
) -> Vec<LutronEffect> {
    let mut effects = Vec::new();

    for status in extract_zone_statuses(body) {
        let Some(zone_id) = status.zone.id() else {
            continue;
        };
        let Some(zone) = state.topology.zones_by_id.get(zone_id) else {
            continue;
        };
        let Some(reading) = status.reading() else {
            continue;
        };
        let level = reading.normalized().as_f64();
        if zone.kind == ZoneKind::Dimmer {
            effects.push(LutronEffect::EmitFact {
                path: zone.path.clone(),
                fact: LutronFact::Brightness(BrightnessState { level }),
            });
        }
        effects.push(LutronEffect::EmitFact {
            path: zone.path.clone(),
            fact: LutronFact::Switch(SwitchState { on: level > 0.0 }),
        });
    }

    effects
}

pub(crate) fn project_occupancy_statuses(
    state: &LutronState,
    body: Option<&serde_json::Value>,
) -> Vec<LutronEffect> {
    let mut effects = Vec::new();

    for status in extract_occupancy_statuses(body) {
        let Some(group_id) = status.occupancy_group.id() else {
            continue;
        };
        let Some(group) = state.topology.occupancy_by_id.get(group_id) else {
            continue;
        };
        let occupied = match status.occupancy_status {
            OccupancyStatus::Occupied => true,
            OccupancyStatus::Unoccupied | OccupancyStatus::Unknown | OccupancyStatus::Other => {
                false
            }
        };
        effects.push(LutronEffect::EmitFact {
            path: group.path.clone(),
            fact: LutronFact::Occupancy(OccupancyState { occupied }),
        });
    }

    effects
}

pub(crate) fn project_push(state: &LutronState, message: &LeapMessage) -> Vec<LutronEffect> {
    if message.header.url == PING_URL {
        return Vec::new();
    }
    if !matches!(
        message.communique_type,
        CommuniqueType::UpdateResponse | CommuniqueType::ReadResponse
    ) {
        return Vec::new();
    }
    project_statuses(state, message.body.as_ref())
}

pub(crate) fn plan_switch(state: &LutronState, path: &str, on: bool) -> Vec<LutronEffect> {
    let Some(zone) = state.topology.zone_at(path) else {
        return vec![unknown_zone_path(path)];
    };
    let leap_level: u8 = if on { 100 } else { 0 };
    vec![LutronEffect::SendLeap {
        message: LeapMessage::go_to_level(&zone.zone_id, leap_level),
        command: LutronCommand::Switch {
            path: path.to_string(),
            kind: zone.kind,
            on,
        },
    }]
}

pub(crate) fn plan_brightness(state: &LutronState, path: &str, level: f64) -> Vec<LutronEffect> {
    // The range check runs before the zone lookup, so a bad level on an unknown path still
    // reports invalid_level rather than unknown_zone.
    let Some(level) = ZoneLevel::requested(level) else {
        return vec![rejected(
            "invalid_level",
            format!("brightness level must be in 0.0..=1.0, got {level}"),
        )];
    };
    let Some(zone) = state.topology.zone_at(path) else {
        return vec![unknown_zone_path(path)];
    };
    if zone.kind != ZoneKind::Dimmer {
        return vec![rejected(
            "not_dimmable",
            format!(
                "zone '{}' does not support brightness@1",
                sanitize_bridge_text(&zone.zone_id)
            ),
        )];
    }
    let leap_level = level.normalized().to_percent_u8();
    vec![LutronEffect::SendLeap {
        message: LeapMessage::go_to_level(&zone.zone_id, leap_level),
        command: LutronCommand::Brightness {
            path: path.to_string(),
            leap_level,
        },
    }]
}

pub(crate) fn project_reply(command: &LutronCommand, reply: &LeapMessage) -> Vec<LutronEffect> {
    if reply.check_status().is_err() {
        return vec![leap_error(reply)];
    }
    let reported = extract_zone_statuses(reply.body.as_ref())
        .first()
        .and_then(ZoneStatus::reading);
    match command {
        LutronCommand::Switch { kind, on, .. } => {
            let confirmed_level = reported
                .unwrap_or(if *on { ZoneLevel::On } else { ZoneLevel::Off })
                .normalized()
                .as_f64();
            let confirmed_on = confirmed_level > 0.0;
            let caused_facts = if *kind == ZoneKind::Dimmer {
                vec![LutronFact::Brightness(BrightnessState {
                    level: confirmed_level,
                })]
            } else {
                Vec::new()
            };
            vec![LutronEffect::Respond {
                fact: LutronFact::Switch(SwitchState { on: confirmed_on }),
                caused_facts,
            }]
        }
        LutronCommand::Brightness { leap_level, .. } => {
            let confirmed_level = reported
                .unwrap_or_else(|| ZoneLevel::from_percent(*leap_level))
                .normalized()
                .as_f64();
            vec![LutronEffect::Respond {
                fact: LutronFact::Brightness(BrightnessState {
                    level: confirmed_level,
                }),
                caused_facts: vec![LutronFact::Switch(SwitchState {
                    on: confirmed_level > 0.0,
                })],
            }]
        }
    }
}

fn rejected(code: &str, message: String) -> LutronEffect {
    LutronEffect::Rejected {
        code: code.to_string(),
        message,
    }
}

fn unknown_zone_path(path: &str) -> LutronEffect {
    rejected("unknown_zone", format!("no LEAP zone at '{path}'"))
}

/// Rebuilds the `leap_error` rejection from sanitised bridge text.
///
/// The bridge's own message is deliberately not forwarded: only the code and the message shape
/// the adapter has always produced are kept, with the url and status code sanitised.
fn leap_error(reply: &LeapMessage) -> LutronEffect {
    let status = reply
        .header
        .status_code
        .as_deref()
        .unwrap_or("exception")
        .to_string();
    rejected(
        "leap_error",
        format!(
            "LEAP request to '{}' failed: {}",
            sanitize_bridge_text(&reply.header.url),
            sanitize_bridge_text(&status)
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::leap::{LeapArea, LeapDevice, LeapHeader};

    fn areas(body: serde_json::Value) -> AreasBody {
        serde_json::from_value(body).unwrap()
    }

    fn devices(body: serde_json::Value) -> DevicesBody {
        serde_json::from_value(body).unwrap()
    }

    fn zones(body: serde_json::Value) -> ZonesBody {
        serde_json::from_value(body).unwrap()
    }

    fn groups(body: serde_json::Value) -> OccupancyGroupsBody {
        serde_json::from_value(body).unwrap()
    }

    fn empty_topology() -> LutronInput {
        LutronInput::Topology {
            areas: areas(serde_json::json!({})),
            devices: devices(serde_json::json!({})),
            zones: zones(serde_json::json!({})),
            occupancy_groups: groups(serde_json::json!({})),
        }
    }

    fn mounted_paths(effects: &[LutronEffect]) -> Vec<String> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                LutronEffect::MountThing { path, .. } => Some(path.clone()),
                _ => None,
            })
            .collect()
    }

    fn rejected_code(effects: &[LutronEffect]) -> Option<String> {
        match effects {
            [LutronEffect::Rejected { code, .. }] => Some(code.clone()),
            _ => None,
        }
    }

    #[test]
    fn slugging_lowercases_and_collapses_separator_runs() {
        assert_eq!(slugify_segment("Area Alpha"), "area_alpha");
        assert_eq!(slugify_segment("  Dimmer  1  "), "dimmer_1");
        assert_eq!(slugify_segment("--Weird__Name--"), "weird_name");
        assert_eq!(slugify_segment("Ünïcødé ✨"), "n_c_d");
        assert_eq!(slugify_segment("___"), "");
        assert_eq!(slugify_segment(""), "");
    }

    #[test]
    fn canonical_paths_trim_a_trailing_slash_on_the_prefix() {
        assert_eq!(zone_path("/lutron", "1"), "/lutron/zone/1");
        assert_eq!(zone_path("/lutron/", "1"), "/lutron/zone/1");
        assert_eq!(occupancy_path("/lutron//", "7"), "/lutron/occupancy/7");
    }

    #[test]
    fn root_area_never_contributes_a_slug() {
        let mut reducer = LutronReducer::new("/lutron", true);
        let effects = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({
                "Areas": [
                    { "href": "/area/0", "Name": "root", "AssociatedZones": [{ "href": "/zone/1" }] },
                    { "href": "/area/1", "Name": "Area Alpha", "AssociatedZones": [{ "href": "/zone/2" }] }
                ]
            })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [
                    { "href": "/zone/1", "Name": "Dimmer 1" },
                    { "href": "/zone/2", "Name": "Dimmer 2" }
                ]
            })),
            occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [] })),
        });
        assert_eq!(
            mounted_paths(&effects),
            vec![
                "/lutron/dimmer_1".to_string(),
                "/lutron/area_alpha/dimmer_2".to_string()
            ]
        );
        assert!(!effects.is_empty());
    }

    #[test]
    fn zone_associated_area_beats_the_area_zone_map() {
        // /zone/1 declares /area/9 (no slug), while /area/1 claims it through AssociatedZones.
        // The declared area wins outright, so the fallback must not be consulted.
        let mut reducer = LutronReducer::new("/lutron", true);
        let effects = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({
                "Areas": [
                    { "href": "/area/1", "Name": "Area Alpha", "AssociatedZones": [{ "href": "/zone/1" }] },
                    { "href": "/area/9", "Name": "root" }
                ]
            })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [{ "href": "/zone/1", "Name": "Dimmer 1", "AssociatedArea": { "href": "/area/9" } }]
            })),
            occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [] })),
        });
        assert_eq!(
            mounted_paths(&effects),
            vec!["/lutron/dimmer_1".to_string()]
        );
    }

    #[test]
    fn device_area_fills_only_a_missing_zone_area() {
        let mut reducer = LutronReducer::new("/lutron", true);
        let effects = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({
                "Areas": [
                    { "href": "/area/1", "Name": "Area Alpha", "AssociatedZones": [{ "href": "/zone/1" }] },
                    { "href": "/area/2", "Name": "Area Beta" }
                ]
            })),
            devices: devices(serde_json::json!({
                "Devices": [
                    {
                        "href": "/device/1",
                        "Name": "Dimmer 1",
                        "DeviceType": "WallDimmer",
                        "LocalZones": [{ "href": "/zone/1" }, { "href": "/zone/2" }],
                        "AssociatedArea": { "href": "/area/2" }
                    }
                ]
            })),
            zones: zones(serde_json::json!({
                "Zones": [
                    { "href": "/zone/1", "Name": "One" },
                    { "href": "/zone/2", "Name": "Two" }
                ]
            })),
            occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [] })),
        });
        assert_eq!(
            mounted_paths(&effects),
            vec![
                "/lutron/area_alpha/one".to_string(),
                "/lutron/area_beta/two".to_string()
            ]
        );
        assert_eq!(reducer.state().zone_kind("1"), Some(ZoneKind::Dimmer));
    }

    #[test]
    fn zone_kind_wiring_prefers_control_type_then_device_type() {
        let mut reducer = LutronReducer::new("/lutron", false);
        reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({
                "Devices": [
                    { "href": "/device/1", "Name": "d1", "DeviceType": "WallSwitch", "LocalZones": [{ "href": "/zone/2" }] },
                    { "href": "/device/2", "Name": "d2", "DeviceType": "PlugInDimmer", "LocalZones": [{ "href": "/zone/3" }] }
                ]
            })),
            zones: zones(serde_json::json!({
                "Zones": [
                    { "href": "/zone/1", "Name": "one", "ControlType": "Dimmed" },
                    { "href": "/zone/2", "Name": "two", "ControlType": "Switched" },
                    { "href": "/zone/3", "Name": "three" },
                    { "href": "/zone/4", "Name": "four" }
                ]
            })),
            occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [] })),
        });
        assert_eq!(reducer.state().zone_kind("1"), Some(ZoneKind::Dimmer));
        assert_eq!(reducer.state().zone_kind("2"), Some(ZoneKind::Switch));
        assert_eq!(reducer.state().zone_kind("3"), Some(ZoneKind::Dimmer));
        assert_eq!(reducer.state().zone_kind("4"), Some(ZoneKind::Switch));
        assert_eq!(reducer.state().mounted_zone_count(), 4);
    }

    #[test]
    fn mount_effects_declare_the_schemas_per_kind() {
        let mut reducer = LutronReducer::new("/lutron", false);
        let effects = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [
                    { "href": "/zone/1", "Name": "one", "ControlType": "Dimmed" },
                    { "href": "/zone/2", "Name": "two", "ControlType": "Switched" }
                ]
            })),
            occupancy_groups: groups(serde_json::json!({
                "OccupancyGroups": [{ "href": "/occupancygroup/1" }]
            })),
        });
        assert_eq!(
            effects,
            vec![
                LutronEffect::MountThing {
                    path: "/lutron/zone/1".to_string(),
                    emitted: vec![LutronSchema::Switch, LutronSchema::Brightness],
                    accepted: vec![LutronSchema::Switch, LutronSchema::Brightness],
                },
                LutronEffect::MountThing {
                    path: "/lutron/zone/2".to_string(),
                    emitted: vec![LutronSchema::Switch],
                    accepted: vec![LutronSchema::Switch],
                },
                LutronEffect::MountThing {
                    path: "/lutron/occupancy/1".to_string(),
                    emitted: vec![LutronSchema::Occupancy],
                    accepted: vec![],
                },
            ]
        );
    }

    fn dimmer_state() -> LutronReducer {
        let mut reducer = LutronReducer::new("/lutron", false);
        reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [
                    { "href": "/zone/1", "Name": "one", "ControlType": "Dimmed" },
                    { "href": "/zone/2", "Name": "two", "ControlType": "Switched" }
                ]
            })),
            occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [] })),
        });
        reducer
    }

    #[test]
    fn go_to_level_encoding_matches_the_requested_level() {
        let mut reducer = dimmer_state();
        let effects = reducer.reduce(LutronInput::BrightnessRequest {
            path: "/lutron/zone/1".to_string(),
            level: 0.65,
        });
        match &effects[..] {
            [LutronEffect::SendLeap { message, command }] => {
                assert_eq!(message.header.url, "/zone/1/commandprocessor");
                let body = message.body.as_ref().unwrap();
                assert_eq!(body["Command"]["CommandType"], "GoToLevel");
                assert_eq!(body["Command"]["Parameter"][0]["Value"], 65);
                assert_eq!(
                    command,
                    &LutronCommand::Brightness {
                        path: "/lutron/zone/1".to_string(),
                        leap_level: 65
                    }
                );
            }
            other => panic!("expected one SendLeap, got {other:?}"),
        }

        for (level, expected) in [(0.0, 0u8), (1.0, 100), (0.004, 0), (0.005, 1), (0.999, 100)] {
            let effects = reducer.reduce(LutronInput::BrightnessRequest {
                path: "/lutron/zone/1".to_string(),
                level,
            });
            match &effects[..] {
                [LutronEffect::SendLeap { command, .. }] => match command {
                    LutronCommand::Brightness { leap_level, .. } => {
                        assert_eq!(*leap_level, expected, "level {level}")
                    }
                    other => panic!("expected a brightness command, got {other:?}"),
                },
                other => panic!("expected one SendLeap, got {other:?}"),
            }
        }
    }

    #[test]
    fn switch_request_encodes_one_hundred_or_zero() {
        let mut reducer = dimmer_state();
        for (on, expected) in [(true, 100u8), (false, 0)] {
            let effects = reducer.reduce(LutronInput::SwitchRequest {
                path: "/lutron/zone/2".to_string(),
                on,
            });
            match &effects[..] {
                [LutronEffect::SendLeap { message, command }] => {
                    assert_eq!(message.header.url, "/zone/2/commandprocessor");
                    let body = message.body.as_ref().unwrap();
                    assert_eq!(body["Command"]["Parameter"][0]["Value"], expected);
                    assert_eq!(
                        command,
                        &LutronCommand::Switch {
                            path: "/lutron/zone/2".to_string(),
                            kind: ZoneKind::Switch,
                            on
                        }
                    );
                }
                other => panic!("expected one SendLeap, got {other:?}"),
            }
        }
    }

    #[test]
    fn level_validation_runs_before_the_zone_lookup() {
        let mut reducer = dimmer_state();
        for level in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1, 1.5] {
            let effects = reducer.reduce(LutronInput::BrightnessRequest {
                path: "/lutron/zone/does-not-exist".to_string(),
                level,
            });
            assert_eq!(rejected_code(&effects).as_deref(), Some("invalid_level"));
        }
        let effects = reducer.reduce(LutronInput::BrightnessRequest {
            path: "/lutron/zone/does-not-exist".to_string(),
            level: 0.5,
        });
        assert_eq!(rejected_code(&effects).as_deref(), Some("unknown_zone"));

        let effects = reducer.reduce(LutronInput::BrightnessRequest {
            path: "/lutron/zone/2".to_string(),
            level: 0.5,
        });
        assert_eq!(rejected_code(&effects).as_deref(), Some("not_dimmable"));
    }

    #[test]
    fn unknown_paths_and_ids_are_rejected_with_todays_messages() {
        let mut reducer = dimmer_state();
        let effects = reducer.reduce(LutronInput::SwitchRequest {
            path: "/lutron/zone/9".to_string(),
            on: true,
        });
        assert_eq!(
            effects,
            vec![LutronEffect::Rejected {
                code: "unknown_zone".to_string(),
                message: "no LEAP zone at '/lutron/zone/9'".to_string(),
            }]
        );
    }

    #[test]
    fn reply_projection_falls_back_to_the_requested_state() {
        let mut reducer = dimmer_state();
        let empty = LeapMessage {
            communique_type: CommuniqueType::UpdateResponse,
            header: LeapHeader::new("/zone/1/commandprocessor"),
            body: None,
        };
        let effects = reducer.reduce(LutronInput::CommandReply {
            command: LutronCommand::Brightness {
                path: "/lutron/zone/1".to_string(),
                leap_level: 42,
            },
            reply: empty.clone(),
        });
        assert_eq!(
            effects,
            vec![LutronEffect::Respond {
                fact: LutronFact::Brightness(BrightnessState { level: 0.42 }),
                caused_facts: vec![LutronFact::Switch(SwitchState { on: true })],
            }]
        );

        let effects = reducer.reduce(LutronInput::CommandReply {
            command: LutronCommand::Switch {
                path: "/lutron/zone/1".to_string(),
                kind: ZoneKind::Dimmer,
                on: false,
            },
            reply: empty.clone(),
        });
        assert_eq!(
            effects,
            vec![LutronEffect::Respond {
                fact: LutronFact::Switch(SwitchState { on: false }),
                caused_facts: vec![LutronFact::Brightness(BrightnessState { level: 0.0 })],
            }]
        );

        let effects = reducer.reduce(LutronInput::CommandReply {
            command: LutronCommand::Switch {
                path: "/lutron/zone/2".to_string(),
                kind: ZoneKind::Switch,
                on: true,
            },
            reply: empty,
        });
        assert_eq!(
            effects,
            vec![LutronEffect::Respond {
                fact: LutronFact::Switch(SwitchState { on: true }),
                caused_facts: vec![],
            }]
        );
    }

    #[test]
    fn reply_projection_prefers_the_bridge_status() {
        let mut reducer = dimmer_state();
        let reply = LeapMessage {
            communique_type: CommuniqueType::UpdateResponse,
            header: LeapHeader::new("/zone/1/commandprocessor"),
            body: Some(serde_json::json!({
                "ZoneStatus": { "Zone": { "href": "/zone/1" }, "Level": 30 }
            })),
        };
        let effects = reducer.reduce(LutronInput::CommandReply {
            command: LutronCommand::Switch {
                path: "/lutron/zone/1".to_string(),
                kind: ZoneKind::Dimmer,
                on: true,
            },
            reply,
        });
        assert_eq!(
            effects,
            vec![LutronEffect::Respond {
                fact: LutronFact::Switch(SwitchState { on: true }),
                caused_facts: vec![LutronFact::Brightness(BrightnessState { level: 0.3 })],
            }]
        );
    }

    #[test]
    fn an_exception_reply_is_the_only_effect() {
        let mut reducer = dimmer_state();
        let reply = LeapMessage {
            communique_type: CommuniqueType::ExceptionResponse,
            header: LeapHeader {
                url: "/zone/1/commandprocessor".to_string(),
                client_tag: None,
                status_code: Some("404 NotFound".to_string()),
                message_body_type: None,
            },
            body: None,
        };
        let effects = reducer.reduce(LutronInput::CommandReply {
            command: LutronCommand::Brightness {
                path: "/lutron/zone/1".to_string(),
                leap_level: 10,
            },
            reply,
        });
        assert_eq!(rejected_code(&effects).as_deref(), Some("leap_error"));
    }

    #[test]
    fn status_projection_orders_zone_facts_before_occupancy_facts() {
        let mut reducer = LutronReducer::new("/lutron", false);
        reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [{ "href": "/zone/1", "Name": "one", "ControlType": "Dimmed" }]
            })),
            occupancy_groups: groups(serde_json::json!({
                "OccupancyGroups": [{ "href": "/occupancygroup/1" }]
            })),
        });
        let body = serde_json::json!({
            "OccupancyGroupStatuses": [
                { "OccupancyGroup": { "href": "/occupancygroup/1" }, "OccupancyStatus": "Occupied" }
            ],
            "ZoneStatuses": [
                { "Zone": { "href": "/zone/1" }, "Level": 50 }
            ]
        });
        let mut effects = reducer.reduce(LutronInput::ZoneStatusBody {
            body: Some(body.clone()),
        });
        effects.extend(reducer.reduce(LutronInput::OccupancyStatusBody { body: Some(body) }));
        assert_eq!(
            effects,
            vec![
                LutronEffect::EmitFact {
                    path: "/lutron/zone/1".to_string(),
                    fact: LutronFact::Brightness(BrightnessState { level: 0.5 }),
                },
                LutronEffect::EmitFact {
                    path: "/lutron/zone/1".to_string(),
                    fact: LutronFact::Switch(SwitchState { on: true }),
                },
                LutronEffect::EmitFact {
                    path: "/lutron/occupancy/1".to_string(),
                    fact: LutronFact::Occupancy(OccupancyState { occupied: true }),
                },
            ]
        );
    }

    #[test]
    fn each_status_input_projects_only_its_own_kind() {
        let mut reducer = LutronReducer::new("/lutron", false);
        reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [{ "href": "/zone/1", "Name": "one", "ControlType": "Dimmed" }]
            })),
            occupancy_groups: groups(serde_json::json!({
                "OccupancyGroups": [{ "href": "/occupancygroup/1" }]
            })),
        });
        let body = serde_json::json!({
            "OccupancyGroupStatuses": [
                { "OccupancyGroup": { "href": "/occupancygroup/1" }, "OccupancyStatus": "Occupied" }
            ],
            "ZoneStatuses": [
                { "Zone": { "href": "/zone/1" }, "Level": 50 }
            ]
        });
        // A /zone/status body never projects occupancy facts, and vice versa.
        let zone_only = reducer.reduce(LutronInput::ZoneStatusBody {
            body: Some(body.clone()),
        });
        assert_eq!(
            zone_only,
            vec![
                LutronEffect::EmitFact {
                    path: "/lutron/zone/1".to_string(),
                    fact: LutronFact::Brightness(BrightnessState { level: 0.5 }),
                },
                LutronEffect::EmitFact {
                    path: "/lutron/zone/1".to_string(),
                    fact: LutronFact::Switch(SwitchState { on: true }),
                },
            ]
        );
        let occupancy_only = reducer.reduce(LutronInput::OccupancyStatusBody { body: Some(body) });
        assert_eq!(
            occupancy_only,
            vec![LutronEffect::EmitFact {
                path: "/lutron/occupancy/1".to_string(),
                fact: LutronFact::Occupancy(OccupancyState { occupied: true }),
            }]
        );
        // A push frame still projects both kinds.
        let push = LeapMessage {
            communique_type: CommuniqueType::UpdateResponse,
            header: LeapHeader::new("/zone/status"),
            body: Some(serde_json::json!({
                "ZoneStatuses": [{ "Zone": { "href": "/zone/1" }, "Level": 50 }],
                "OccupancyGroupStatuses": [
                    {
                        "OccupancyGroup": { "href": "/occupancygroup/1" },
                        "OccupancyStatus": "Occupied"
                    }
                ]
            })),
        };
        assert_eq!(
            reducer
                .reduce(LutronInput::PushMessage { message: push })
                .len(),
            3
        );
    }

    #[test]
    fn ping_and_unsupported_push_frames_project_nothing() {
        let mut reducer = dimmer_state();
        let ping = LeapMessage {
            communique_type: CommuniqueType::ReadResponse,
            header: LeapHeader::new(PING_URL),
            body: Some(serde_json::json!({
                "ZoneStatus": { "Zone": { "href": "/zone/1" }, "Level": 10 }
            })),
        };
        assert!(reducer
            .reduce(LutronInput::PushMessage { message: ping })
            .is_empty());

        let subscribe = LeapMessage {
            communique_type: CommuniqueType::SubscribeResponse,
            header: LeapHeader::new("/zone/status"),
            body: Some(serde_json::json!({
                "ZoneStatus": { "Zone": { "href": "/zone/1" }, "Level": 10 }
            })),
        };
        assert!(reducer
            .reduce(LutronInput::PushMessage { message: subscribe })
            .is_empty());
    }

    #[test]
    fn an_empty_topology_mounts_nothing_and_leaves_the_state_untouched() {
        let mut reducer = LutronReducer::new("/lutron", true);
        let effects = reducer.reduce(empty_topology());
        assert!(effects.is_empty());
        assert_eq!(reducer.state().mounted_zone_count(), 0);
        assert_eq!(reducer.state().mounted_occupancy_count(), 0);
        assert_eq!(reducer.state().owned_prefix(), "/lutron");
        assert!(reducer.state().friendly_paths());
    }

    #[test]
    fn requests_and_replies_never_mutate_the_state() {
        let mut reducer = dimmer_state();
        let before = reducer.state().clone();
        reducer.reduce(LutronInput::SwitchRequest {
            path: "/lutron/zone/1".to_string(),
            on: true,
        });
        reducer.reduce(LutronInput::BrightnessRequest {
            path: "/lutron/zone/1".to_string(),
            level: 0.5,
        });
        reducer.reduce(LutronInput::CommandReply {
            command: LutronCommand::Brightness {
                path: "/lutron/zone/1".to_string(),
                leap_level: 50,
            },
            reply: LeapMessage {
                communique_type: CommuniqueType::UpdateResponse,
                header: LeapHeader::new("/zone/1/commandprocessor"),
                body: None,
            },
        });
        assert_eq!(reducer.state(), &before);
    }

    #[test]
    fn the_free_function_and_the_in_place_reducer_agree() {
        let (state, effects) = reduce(
            LutronState::new("/lutron", false),
            LutronInput::Topology {
                areas: areas(serde_json::json!({ "Areas": [] })),
                devices: devices(serde_json::json!({ "Devices": [] })),
                zones: zones(serde_json::json!({
                    "Zones": [{ "href": "/zone/1", "Name": "one", "ControlType": "Dimmed" }]
                })),
                occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [] })),
            },
        );
        let mut reducer = LutronReducer::new("/lutron", false);
        let in_place = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [{ "href": "/zone/1", "Name": "one", "ControlType": "Dimmed" }]
            })),
            occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [] })),
        });
        assert_eq!(effects, in_place);
        assert_eq!(&state, reducer.state());
    }

    #[test]
    fn decode_leap_frame_round_trips_and_reports_bad_frames() {
        let raw = serde_json::json!({
            "CommuniqueType": "ReadResponse",
            "Header": { "Url": "/zone/status", "StatusCode": "200 OK" },
            "Body": { "ZoneStatuses": [] }
        });
        let message = decode_leap_frame(&raw).unwrap();
        assert_eq!(message.communique_type, CommuniqueType::ReadResponse);
        assert_eq!(message.header.url, "/zone/status");
        assert!(decode_leap_frame(&serde_json::json!({ "nope": true })).is_err());
    }

    #[test]
    fn area_and_group_helpers_are_ignored_by_the_reducer_but_stay_pure() {
        // Guards the two unused-by-the-shell record fields against silent removal.
        let area = LeapArea {
            href: "/area/1".to_string(),
            name: "Area Alpha".to_string(),
            associated_zones: Vec::new(),
            associated_occupancy_groups: Vec::new(),
        };
        assert_eq!(slugify_segment(&area.name), "area_alpha");
        let device = LeapDevice {
            href: "/device/1".to_string(),
            name: "Dimmer 1".to_string(),
            device_type: Some("WallDimmer".to_string()),
            local_zones: Vec::new(),
            associated_area: None,
        };
        assert_eq!(
            ZoneKind::classify(None, device.device_type.as_deref()),
            ZoneKind::Dimmer
        );

        let mut reducer = LutronReducer::new("/lutron", false);
        reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({ "Zones": [] })),
            occupancy_groups: groups(serde_json::json!({
                "OccupancyGroups": [{ "href": "/occupancygroup/4" }]
            })),
        });
        assert_eq!(
            reducer
                .state()
                .occupancy_group_for_path("/lutron/occupancy/4"),
            Some("4")
        );
        assert_eq!(
            reducer.state().occupancy_path_for("4"),
            Some("/lutron/occupancy/4")
        );
        assert_eq!(reducer.state().zone_id_for_path("/lutron/zone/4"), None);
        assert_eq!(reducer.state().zone_path_for("4"), None);
    }

    #[test]
    fn unknown_occupancy_clears_a_previous_occupied_fact() {
        let mut reducer = LutronReducer::new("/lutron", false);
        reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({ "Zones": [] })),
            occupancy_groups: groups(serde_json::json!({
                "OccupancyGroups": [{ "href": "/occupancygroup/1" }]
            })),
        });
        for (status, occupied) in [
            ("Occupied", true),
            ("Unknown", false),
            ("Unavailable", false),
        ] {
            let effects = reducer.reduce(LutronInput::OccupancyStatusBody {
                body: Some(serde_json::json!({"OccupancyGroupStatus": {
                    "OccupancyGroup": {"href": "/occupancygroup/1"}, "OccupancyStatus": status
                }})),
            });
            assert_eq!(
                effects,
                vec![LutronEffect::EmitFact {
                    path: "/lutron/occupancy/1".to_string(),
                    fact: LutronFact::Occupancy(OccupancyState { occupied }),
                }]
            );
        }
    }

    #[test]
    fn a_topology_input_is_a_full_snapshot() {
        let mut reducer = dimmer_state();
        assert_eq!(
            reducer.state().zone_id_for_path("/lutron/zone/2"),
            Some("2")
        );

        // The bridge now reports zone 1 only: zone 2 must stop resolving entirely.
        let effects = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [{ "href": "/zone/1", "Name": "one", "ControlType": "Dimmed" }]
            })),
            occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [] })),
        });
        assert_eq!(mounted_paths(&effects), vec!["/lutron/zone/1".to_string()]);
        assert!(effects.contains(&LutronEffect::UnmountThing {
            path: "/lutron/zone/2".to_string(),
        }));
        assert_eq!(reducer.state().mounted_zone_count(), 1);
        assert_eq!(reducer.state().zone_id_for_path("/lutron/zone/2"), None);
        assert_eq!(reducer.state().zone_kind("2"), None);

        let effects = reducer.reduce(LutronInput::SwitchRequest {
            path: "/lutron/zone/2".to_string(),
            on: true,
        });
        assert_eq!(rejected_code(&effects).as_deref(), Some("unknown_zone"));
    }

    #[test]
    fn an_empty_snapshot_never_wipes_a_populated_model() {
        // A bridge that answers a discovery read with 2xx and nothing in it is reporting a
        // failed sync, not a bridge with no zones: control must keep working.
        let mut reducer = dimmer_state();
        let before = reducer.state().clone();

        let effects = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({ "Zones": [] })),
            occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [] })),
        });
        assert!(effects.is_empty(), "an empty snapshot must emit nothing");
        assert_eq!(reducer.state(), &before);

        let effects = reducer.reduce(LutronInput::SwitchRequest {
            path: "/lutron/zone/1".to_string(),
            on: true,
        });
        assert!(
            matches!(effects.as_slice(), [LutronEffect::SendLeap { .. }]),
            "the previous model must still answer requests"
        );
    }

    #[test]
    fn an_empty_snapshot_still_initialises_an_empty_model() {
        let mut reducer = LutronReducer::new("/lutron", false);
        let effects = reducer.reduce(empty_topology());
        assert!(effects.is_empty());
        assert_eq!(reducer.state().mounted_zone_count(), 0);
        assert_eq!(reducer.state().mounted_occupancy_count(), 0);
    }

    #[test]
    fn an_unchanged_topology_reproduces_the_same_effects() {
        let topology = || LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [
                    { "href": "/zone/1", "Name": "one", "ControlType": "Dimmed" },
                    { "href": "/zone/2", "Name": "two", "ControlType": "Switched" }
                ]
            })),
            occupancy_groups: groups(serde_json::json!({
                "OccupancyGroups": [{ "href": "/occupancygroup/1" }]
            })),
        };
        let mut reducer = LutronReducer::new("/lutron", false);
        let first = reducer.reduce(topology());
        let second = reducer.reduce(topology());
        assert_eq!(first, second);
    }

    #[test]
    fn repeated_ids_cannot_create_aliases_or_orphaned_mounts() {
        let mut reducer = LutronReducer::new("/lutron", true);
        let group = serde_json::json!({
            "href": "/occupancygroup/1",
            "AssociatedAreas": [{ "Area": { "href": "/area/1" } }],
            "AssociatedSensors": [{ "OccupancySensor": { "href": "/device/4" } }]
        });
        let effects = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({
                "Areas": [{ "href": "/area/1", "Name": "Hall" }]
            })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [
                    { "href": "/zone/1", "Name": "Lamp", "ControlType": "Switched" },
                    { "href": "/zone/1", "Name": "Alias", "ControlType": "Dimmed" }
                ]
            })),
            occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [group, group] })),
        });
        assert_eq!(
            mounted_paths(&effects),
            vec!["/lutron/lamp", "/lutron/hall/hall_occupancy"]
        );
        assert_eq!(reducer.state().zone_id_for_path("/lutron/alias"), None);
        assert_eq!(reducer.state().zone_kind("1"), Some(ZoneKind::Switch));
        for path in mounted_paths(&effects) {
            reducer.reduce(LutronInput::Forget { path: path.clone() });
            assert_eq!(reducer.state().zone_id_for_path(&path), None);
            assert_eq!(reducer.state().occupancy_group_for_path(&path), None);
        }
        assert_eq!(reducer.state().mounted_zone_count(), 0);
        assert_eq!(reducer.state().mounted_occupancy_count(), 0);
    }

    #[test]
    fn forget_drops_the_entry_from_both_maps_and_emits_nothing() {
        let mut reducer = LutronReducer::new("/lutron", false);
        reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [{ "href": "/zone/1", "Name": "one", "ControlType": "Dimmed" }]
            })),
            occupancy_groups: groups(serde_json::json!({
                "OccupancyGroups": [{ "href": "/occupancygroup/1" }]
            })),
        });
        let effects = reducer.reduce(LutronInput::Forget {
            path: "/lutron/zone/1".to_string(),
        });
        assert!(effects.is_empty());
        assert_eq!(reducer.state().zone_id_for_path("/lutron/zone/1"), None);
        assert_eq!(reducer.state().zone_kind("1"), None);
        assert_eq!(reducer.state().mounted_zone_count(), 0);

        let effects = reducer.reduce(LutronInput::Forget {
            path: "/lutron/occupancy/1".to_string(),
        });
        assert!(effects.is_empty());
        assert_eq!(reducer.state().occupancy_path_for("1"), None);
        assert_eq!(reducer.state().mounted_occupancy_count(), 0);
    }

    #[test]
    fn hostile_bridge_ids_are_skipped_entirely() {
        let long_id = "a".repeat(MAX_ID_LEN + 1);
        let mut body = serde_json::json!({
            "Zones": [
                { "href": "/zone/ok", "Name": "ok", "ControlType": "Dimmed" },
                { "href": "/zone/a:b", "Name": "colon", "ControlType": "Dimmed" },
                { "href": "/zone/a b", "Name": "space", "ControlType": "Dimmed" },
                { "href": "/zone/..", "Name": "dotdot", "ControlType": "Dimmed" },
                { "href": "/zone/.", "Name": "dot", "ControlType": "Dimmed" }
            ]
        });
        body["Zones"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({ "href": format!("/zone/{long_id}"), "Name": "long" }));

        let mut reducer = LutronReducer::new("/lutron", false);
        let effects = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(body),
            occupancy_groups: groups(serde_json::json!({
                "OccupancyGroups": [
                    { "href": "/occupancygroup/ok" },
                    { "href": "/occupancygroup/a:b" }
                ]
            })),
        });
        assert_eq!(
            mounted_paths(&effects),
            vec![
                "/lutron/zone/ok".to_string(),
                "/lutron/occupancy/ok".to_string()
            ]
        );
        assert_eq!(reducer.state().mounted_zone_count(), 1);
        assert_eq!(reducer.state().mounted_occupancy_count(), 1);
        assert_eq!(reducer.state().zone_kind("a:b"), None);
    }

    #[test]
    fn tracked_resources_are_capped_in_input_order() {
        let mut reducer = LutronReducer::new("/lutron", false);
        let over = MAX_TRACKED_RESOURCES + 10;
        let items: Vec<serde_json::Value> = (0..over)
            .map(|index| {
                serde_json::json!({
                    "href": format!("/zone/{index}"),
                    "Name": format!("zone {index}"),
                    "ControlType": "Dimmed"
                })
            })
            .collect();
        let effects = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({ "Areas": [] })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({ "Zones": items })),
            occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [] })),
        });
        assert_eq!(mounted_paths(&effects).len(), MAX_TRACKED_RESOURCES);
        assert_eq!(reducer.state().mounted_zone_count(), MAX_TRACKED_RESOURCES);
        // The first entries win; the tail is dropped.
        assert_eq!(
            reducer.state().zone_id_for_path("/lutron/zone/0"),
            Some("0")
        );
        assert_eq!(
            reducer
                .state()
                .zone_id_for_path(&format!("/lutron/zone/{}", MAX_TRACKED_RESOURCES)),
            None
        );
    }

    #[test]
    fn long_names_are_truncated_before_slugging() {
        let area_name = "a".repeat(MAX_NAME_LEN + 50);
        let zone_name = "n".repeat(MAX_NAME_LEN + 50);
        let mut reducer = LutronReducer::new("/lutron", true);
        let effects = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({
                "Areas": [{ "href": "/area/1", "Name": area_name, "AssociatedZones": [{ "href": "/zone/1" }] }]
            })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [{ "href": "/zone/1", "Name": zone_name, "ControlType": "Dimmed" }]
            })),
            occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [] })),
        });
        let expected = format!(
            "/lutron/{}/{}",
            "a".repeat(MAX_NAME_LEN),
            "n".repeat(MAX_NAME_LEN)
        );
        assert_eq!(mounted_paths(&effects), vec![expected]);
    }

    #[test]
    fn friendly_paths_are_injective() {
        // Two zones with the same name in one area: the second falls back to its canonical path.
        let mut reducer = LutronReducer::new("/lutron", true);
        let effects = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({
                "Areas": [{
                    "href": "/area/1",
                    "Name": "Area Alpha",
                    "AssociatedZones": [{ "href": "/zone/1" }, { "href": "/zone/2" }]
                }]
            })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [
                    { "href": "/zone/1", "Name": "Lamp", "ControlType": "Dimmed" },
                    { "href": "/zone/2", "Name": "Lamp", "ControlType": "Switched" }
                ]
            })),
            occupancy_groups: groups(serde_json::json!({ "OccupancyGroups": [] })),
        });
        assert_eq!(
            mounted_paths(&effects),
            vec![
                "/lutron/area_alpha/lamp".to_string(),
                "/lutron/zone/2".to_string()
            ]
        );
        assert_eq!(
            reducer.state().zone_id_for_path("/lutron/area_alpha/lamp"),
            Some("1")
        );
        assert_eq!(reducer.state().zone_path_for("2"), Some("/lutron/zone/2"));

        // A zone whose friendly path equals an occupancy group's path: the group falls back.
        let mut reducer = LutronReducer::new("/lutron", true);
        let effects = reducer.reduce(LutronInput::Topology {
            areas: areas(serde_json::json!({
                "Areas": [{ "href": "/area/1", "Name": "Area Alpha" }]
            })),
            devices: devices(serde_json::json!({ "Devices": [] })),
            zones: zones(serde_json::json!({
                "Zones": [{
                    "href": "/zone/1",
                    "Name": "Area Alpha Occupancy",
                    "ControlType": "Dimmed",
                    "AssociatedArea": { "href": "/area/1" }
                }]
            })),
            occupancy_groups: groups(serde_json::json!({
                "OccupancyGroups": [{
                    "href": "/occupancygroup/1",
                    "AssociatedAreas": [{ "Area": { "href": "/area/1" } }],
                    "AssociatedSensors": [{ "OccupancySensor": { "href": "/device/4" } }]
                }]
            })),
        });
        assert_eq!(
            mounted_paths(&effects),
            vec![
                "/lutron/area_alpha/area_alpha_occupancy".to_string(),
                "/lutron/occupancy/1".to_string()
            ]
        );
        assert_eq!(
            reducer.state().occupancy_path_for("1"),
            Some("/lutron/occupancy/1")
        );
    }

    #[test]
    fn sanitize_bridge_text_drops_control_and_escape_bytes_and_truncates() {
        assert_eq!(sanitize_bridge_text("plain"), "plain");
        assert_eq!(sanitize_bridge_text("a\nb\rc"), "abc");
        assert_eq!(sanitize_bridge_text("\u{1b}[31mred\u{1b}[0m"), "red");
        assert_eq!(sanitize_bridge_text("\u{7}\u{0}bell"), "bell");
        let long = "x".repeat(900 * 1024);
        assert_eq!(
            sanitize_bridge_text(&long).chars().count(),
            MAX_SANITIZED_TEXT_CHARS
        );
    }

    #[test]
    fn a_huge_status_code_produces_a_short_single_line_message() {
        let mut reducer = dimmer_state();
        let reply = LeapMessage {
            communique_type: CommuniqueType::ExceptionResponse,
            header: LeapHeader {
                url: "/zone/1/commandprocessor".to_string(),
                client_tag: None,
                status_code: Some("x".repeat(900 * 1024)),
                message_body_type: None,
            },
            body: None,
        };
        let effects = reducer.reduce(LutronInput::CommandReply {
            command: LutronCommand::Brightness {
                path: "/lutron/zone/1".to_string(),
                leap_level: 10,
            },
            reply,
        });
        match &effects[..] {
            [LutronEffect::Rejected { code, message }] => {
                assert_eq!(code, "leap_error");
                assert!(!message.contains('\n'), "message must be one line");
                assert!(!message.contains('\u{1b}'), "no escape sequences");
                assert!(
                    message.len() < 512,
                    "a 900 KB status code must not reach the message: {} bytes",
                    message.len()
                );
            }
            other => panic!("expected one Rejected, got {other:?}"),
        }
    }

    #[test]
    fn a_status_code_with_newlines_and_escapes_is_sanitised() {
        let mut reducer = dimmer_state();
        let reply = LeapMessage {
            communique_type: CommuniqueType::ExceptionResponse,
            header: LeapHeader {
                url: "/zone/1/commandprocessor\nforged".to_string(),
                client_tag: None,
                status_code: Some("404 NotFound\n\u{1b}[31mfake log line\u{1b}[0m".to_string()),
                message_body_type: None,
            },
            body: None,
        };
        let effects = reducer.reduce(LutronInput::CommandReply {
            command: LutronCommand::Switch {
                path: "/lutron/zone/1".to_string(),
                kind: ZoneKind::Dimmer,
                on: true,
            },
            reply,
        });
        assert_eq!(
            effects,
            vec![LutronEffect::Rejected {
                code: "leap_error".to_string(),
                message: "LEAP request to '/zone/1/commandprocessorforged' failed: \
                          404 NotFoundfake log line"
                    .to_string(),
            }]
        );
    }
}
