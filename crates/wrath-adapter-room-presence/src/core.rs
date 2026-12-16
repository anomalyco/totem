//! The pure functional core of the room-presence Adapter.
//!
//! This module owns every decision the Adapter makes: which scanner's reading counts, how a
//! reading becomes a distance, when a reading expires, which room a device belongs to, when a
//! room change is allowed and which facts that implies. It performs no I/O, consults no clock,
//! takes no lock, spawns nothing and never aborts the process.
//!
//! # Inputs and effects
//!
//! A [`RoomObservation`] is one advertisement as one scanner heard it, with the adapter's
//! monotonic second already attached. A [`RoomInput::Tick`] advances expiry and dwell without a
//! new advertisement. The reducer returns [`RoomEffect`] values: mount a device Thing, publish a
//! `presence.room@1` payload or publish a room's occupancy pair. The shell executes those
//! effects; it never re-derives one.
//!
//! # Hysteresis
//!
//! A room change needs both conditions at once, which is what stops two adjacent rooms from
//! trading a device on every advertisement:
//!
//! 1. **Margin.** The challenger's best distance must beat the current room's best distance by
//!    at least [`RoomPresenceConfig::distance_margin_m`]. A device standing in a doorway is
//!    therefore allowed to keep its current room.
//! 2. **Dwell.** The same challenger must stay ahead for [`RoomPresenceConfig::dwell_secs`].
//!    The candidate clock restarts whenever the challenger weakens or another room leads.
//!
//! A device with no current room takes the nearest room at once, and a current room with no
//! fresh reading loses immediately: hysteresis protects a supported room, not a stale one.
//!
//! # Bounds
//!
//! The device table is fixed by configuration ([`MAX_DEVICES`]), so an unknown address can never
//! grow it. Readings are kept per configured scanner only, and every timestamp comparison uses a
//! saturating subtraction, so a clock that moves backwards cannot wrap an age into freshness.
//!
//! # Determinism
//!
//! Maps are ordered, tie-breaks prefer the earlier room and scanner in that order, and all
//! arithmetic is either checked, saturating or delegated to [`crate::math`]. Replaying one
//! recorded room walk therefore produces exactly the same effects.

use std::collections::BTreeMap;

use wrath_adapter_sdk::schemas::OccupancyState;

use crate::config::{normalize_address, RoomPresenceConfig, RoomPresenceConfigError, MAX_DEVICES};
use crate::math::{self, Point, RssiFilter};
use crate::schemas::{PresenceRoomPayload, RoomOccupancyPayload};

/// A distance change smaller than this many metres is not worth a new fact.
pub const PRESENCE_DISTANCE_EPSILON_M: f64 = 0.5;
/// A confidence change smaller than this is not worth a new fact.
pub const PRESENCE_CONFIDENCE_EPSILON: f64 = 0.1;

/// One advertisement as one configured scanner heard it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomObservation {
    /// Normalized public address, when the source reported one.
    pub address: Option<String>,
    /// Opaque tag an upstream source attached to a rotating address, lowercased.
    pub irk_tag: Option<String>,
    /// Normalized scanner identifier (`scanner` or `source` on the bus payload).
    pub scanner: String,
    /// Received signal strength in dBm.
    pub rssi_dbm: i16,
    /// Adapter monotonic time in whole seconds.
    pub at_secs: u64,
}

/// One input to the reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomInput {
    /// A scanner heard a tracked device.
    Advertisement(RoomObservation),
    /// Time advanced; expiry and dwell are re-evaluated for every tracked device.
    Tick {
        /// Adapter monotonic time in whole seconds.
        at_secs: u64,
    },
    /// A mount failed; the device may be mounted again on its next fix.
    Forget {
        /// Device slug whose Thing is no longer believed to be mounted.
        device: String,
    },
}

/// A schema a mounted Thing publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomSchema {
    /// `presence.room@1`.
    PresenceRoom,
    /// `presence.room.occupancy@1`.
    RoomOccupancy,
    /// The canonical `occupancy@1`.
    Occupancy,
}

/// One effect the shell must execute, in the order returned.
#[derive(Debug, Clone, PartialEq)]
pub enum RoomEffect {
    /// Mount a device Thing that does not exist yet.
    MountThing {
        /// Absolute Wrath path.
        path: String,
        /// Schemas the Thing publishes.
        schemas: Vec<RoomSchema>,
        /// Device slug, or `None` for a Thing not owned by one device.
        device: Option<String>,
    },
    /// Publish one `presence.room@1` Fact.
    EmitPresence {
        /// Absolute Wrath path of the device Thing.
        path: String,
        /// Typed payload.
        payload: PresenceRoomPayload,
    },
    /// Publish one room's canonical `occupancy@1` and its richer companion.
    EmitRoomOccupancy {
        /// Absolute Wrath path of the room Thing.
        path: String,
        /// Canonical `occupancy@1` payload.
        occupancy: OccupancyState,
        /// `presence.room.occupancy@1` payload.
        summary: RoomOccupancyPayload,
    },
}

#[derive(Debug, Clone, PartialEq)]
enum RoomAssignment {
    Unlocated,
    Located {
        room: String,
    },
    Challenging {
        assigned: String,
        candidate: String,
        since_secs: u64,
    },
}

impl RoomAssignment {
    fn room(&self) -> Option<&str> {
        match self {
            Self::Unlocated => None,
            Self::Located { room } => Some(room),
            Self::Challenging { assigned, .. } => Some(assigned),
        }
    }

    fn choose(
        &self,
        analysis: &RoomAnalysis,
        best_room: String,
        best_distance: f64,
        margin_m: f64,
        dwell_secs: u64,
        at_secs: u64,
    ) -> Self {
        let Some((current, report)) = self
            .room()
            .and_then(|id| analysis.rooms.get(id).map(|r| (id, r)))
        else {
            return Self::Located { room: best_room };
        };
        if current == best_room || !math::beats_by_margin(best_distance, report.distance, margin_m)
        {
            return Self::Located {
                room: current.to_owned(),
            };
        }
        let since_secs = match self {
            Self::Challenging {
                candidate,
                since_secs,
                ..
            } if *candidate == best_room => *since_secs,
            _ => at_secs,
        };
        if at_secs.saturating_sub(since_secs) >= dwell_secs {
            Self::Located { room: best_room }
        } else {
            Self::Challenging {
                assigned: current.to_owned(),
                candidate: best_room,
                since_secs,
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum MountState {
    Unmounted,
    Mounted {
        assignment: RoomAssignment,
        emitted: Option<PresenceRoomPayload>,
    },
}

/// Public, inspectable state of one tracked device.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceState {
    /// Device slug.
    pub id: String,
    mount: MountState,
    /// Distance to the closest scanner in the assigned room.
    pub distance_m: Option<f64>,
    /// Confidence in the assignment.
    pub confidence: f64,
    /// Closest scanner in the assigned room.
    pub nearest_scanner: Option<String>,
    /// Last adapter second this device was heard by any scanner.
    pub last_seen_secs: Option<u64>,
    /// Optional multilaterated position on the deployment plane.
    pub position_m: Option<Point>,
    distances: BTreeMap<String, f64>,
    seen: BTreeMap<String, u64>,
    filters: BTreeMap<String, RssiFilter>,
}

impl DeviceState {
    /// The current room, including during a challenge.
    pub fn assigned_room(&self) -> Option<&str> {
        match &self.mount {
            MountState::Unmounted => None,
            MountState::Mounted { assignment, .. } => assignment.room(),
        }
    }

    /// The challenger, if it is still waiting out the dwell time.
    pub fn candidate_room(&self) -> Option<&str> {
        match &self.mount {
            MountState::Mounted {
                assignment: RoomAssignment::Challenging { candidate, .. },
                ..
            } => Some(candidate),
            _ => None,
        }
    }

    /// Whether the device is placed in a room.
    pub fn located(&self) -> bool {
        self.assigned_room().is_some()
    }

    fn clear_fix(&mut self) {
        self.distance_m = None;
        self.confidence = 0.0;
        self.nearest_scanner = None;
        self.position_m = None;
    }

    fn new(id: String) -> Self {
        Self {
            id,
            mount: MountState::Unmounted,
            distance_m: None,
            confidence: 0.0,
            nearest_scanner: None,
            last_seen_secs: None,
            position_m: None,
            distances: BTreeMap::new(),
            seen: BTreeMap::new(),
            filters: BTreeMap::new(),
        }
    }
}

/// Public, inspectable occupancy state of one configured room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomState {
    /// Room slug.
    pub room: String,
    /// Current occupancy payload.
    pub occupancy: RoomOccupancyPayload,
    /// Last occupancy payload planned for publication.
    pub emitted: Option<RoomOccupancyPayload>,
}

impl RoomState {
    fn new(room: String) -> Self {
        Self {
            occupancy: RoomOccupancyPayload {
                room: room.clone(),
                occupied: false,
                occupant_count: 0,
                occupants: Vec::new(),
            },
            room,
            emitted: None,
        }
    }
}

/// The complete pure state of the room-presence engine.
#[derive(Debug, Clone, PartialEq)]
pub struct RoomPresenceState {
    /// Tracked devices by slug.
    pub devices: BTreeMap<String, DeviceState>,
    /// Configured rooms by slug.
    pub rooms: BTreeMap<String, RoomState>,
}

/// The closest scanner of one room and how many scanners support it.
#[derive(Debug, Clone, PartialEq)]
struct RoomBest {
    distance: f64,
    scanner: String,
    support: usize,
}

/// Fresh distances grouped by room, plus every positioned anchor.
#[derive(Debug, Clone, PartialEq)]
struct RoomAnalysis {
    rooms: BTreeMap<String, RoomBest>,
    anchors: Vec<(Point, f64)>,
}

/// The deterministic reducer shared by the shell.
#[derive(Debug, Clone)]
pub struct RoomPresenceReducer {
    base: String,
    config: RoomPresenceConfig,
    by_address: BTreeMap<String, String>,
    by_irk: BTreeMap<String, String>,
    state: RoomPresenceState,
}

impl RoomPresenceReducer {
    /// Validates `config` and builds an empty reducer rooted at `base`.
    ///
    /// # Errors
    ///
    /// Whatever [`RoomPresenceConfig::validate`] reports.
    pub fn new(
        base: impl Into<String>,
        config: RoomPresenceConfig,
    ) -> Result<Self, RoomPresenceConfigError> {
        config.validate()?;
        let base = normalize_base(&base.into());

        let mut by_address = BTreeMap::new();
        let mut by_irk = BTreeMap::new();
        let mut devices = BTreeMap::new();
        for device in &config.devices {
            if let Some(address) = device.address.as_deref().and_then(normalize_address) {
                by_address.insert(address, device.id.clone());
            }
            if let Some(tag) = device.irk_tag.as_deref() {
                by_irk.insert(tag.trim().to_ascii_lowercase(), device.id.clone());
            }
            devices.insert(device.id.clone(), DeviceState::new(device.id.clone()));
        }

        let mut rooms = BTreeMap::new();
        for room in config.rooms() {
            rooms.insert(room.clone(), RoomState::new(room));
        }

        Ok(Self {
            base,
            config,
            by_address,
            by_irk,
            state: RoomPresenceState { devices, rooms },
        })
    }

    /// Returns the immutable engine state.
    pub fn state(&self) -> &RoomPresenceState {
        &self.state
    }

    /// Returns the validated configuration.
    pub fn config(&self) -> &RoomPresenceConfig {
        &self.config
    }

    /// Returns the normalized path prefix.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Returns the absolute path of a device Thing.
    pub fn device_path(&self, device: &str) -> String {
        format!("{}/devices/{device}", self.base)
    }

    /// Returns the absolute path of a room Thing.
    pub fn room_path(&self, room: &str) -> String {
        format!("{}/rooms/{room}", self.base)
    }

    /// Applies one input and returns the effects it implies.
    pub fn reduce(&mut self, input: RoomInput) -> Vec<RoomEffect> {
        let mut effects = Vec::new();
        match input {
            RoomInput::Advertisement(observation) => {
                self.apply_advertisement(&observation, &mut effects);
                self.refresh_rooms(observation.at_secs, &mut effects);
            }
            RoomInput::Tick { at_secs } => {
                self.apply_tick(at_secs, &mut effects);
                self.refresh_rooms(at_secs, &mut effects);
            }
            RoomInput::Forget { device } => {
                if let Some(state) = self.state.devices.get_mut(&device) {
                    state.mount = MountState::Unmounted;
                    state.clear_fix();
                }
            }
        }
        effects
    }

    /// Marks a room's last planned occupancy as unconfirmed, so the next evaluation plans it
    /// again. The shell calls this when publishing failed.
    pub fn invalidate_room(&mut self, room: &str) {
        if let Some(state) = self.state.rooms.get_mut(room) {
            state.emitted = None;
        }
    }

    /// Marks a device's last planned presence as unconfirmed. The shell calls this when
    /// publishing failed.
    pub fn invalidate_device(&mut self, device: &str) {
        if let Some(state) = self.state.devices.get_mut(device) {
            if let MountState::Mounted { emitted, .. } = &mut state.mount {
                *emitted = None;
            }
        }
    }

    fn apply_advertisement(
        &mut self,
        observation: &RoomObservation,
        effects: &mut Vec<RoomEffect>,
    ) {
        let Some(device_id) = self.resolve_device(observation) else {
            return;
        };
        let Some(scanner) = self
            .config
            .scanners
            .iter()
            .find(|scanner| scanner.id.trim().eq_ignore_ascii_case(&observation.scanner))
            .cloned()
        else {
            return;
        };
        let smoothing = self.config.smoothing;
        let max_distance_m = self.config.max_distance_m;
        let Some(device) = self.state.devices.get_mut(&device_id) else {
            return;
        };
        if device
            .last_seen_secs
            .is_some_and(|last| observation.at_secs < last)
        {
            return;
        }

        let key = normalize_scanner_id(&scanner.id);
        let smoothed = device
            .filters
            .entry(key.clone())
            .or_insert_with(|| RssiFilter::new(smoothing))
            .update(f64::from(observation.rssi_dbm));
        let Some(distance) = math::path_loss_distance_m(
            scanner.tx_power_dbm,
            scanner.calibration_offset_db,
            smoothed,
            scanner.path_loss_exponent,
            max_distance_m,
        ) else {
            return;
        };

        device.distances.insert(key.clone(), distance);
        device.seen.insert(key, observation.at_secs);
        device.last_seen_secs = Some(match device.last_seen_secs {
            Some(last) => last.max(observation.at_secs),
            None => observation.at_secs,
        });

        self.evaluate_device(&device_id, observation.at_secs, effects);
    }

    fn apply_tick(&mut self, at_secs: u64, effects: &mut Vec<RoomEffect>) {
        let ids: Vec<String> = self.state.devices.keys().cloned().collect();
        for device_id in ids {
            let expired = match self
                .state
                .devices
                .get(&device_id)
                .and_then(|state| state.last_seen_secs)
            {
                Some(last) => at_secs.saturating_sub(last) > self.config.stale_after_secs,
                None => true,
            };
            if expired {
                self.expire_device(&device_id, effects);
            } else {
                self.evaluate_device(&device_id, at_secs, effects);
            }
        }
    }

    fn resolve_device(&self, observation: &RoomObservation) -> Option<String> {
        let mut found: Option<&String> = None;
        if let Some(address) = observation.address.as_deref() {
            if let Some(id) = self.by_address.get(address) {
                found = Some(id);
            }
        }
        if let Some(tag) = observation.irk_tag.as_deref() {
            if let Some(id) = self.by_irk.get(&tag.to_ascii_lowercase()) {
                match found {
                    Some(existing) if existing != id => return None,
                    _ => found = Some(id),
                }
            }
        }
        found.cloned()
    }

    fn room_analysis(&self, device_id: &str, at_secs: u64) -> Option<RoomAnalysis> {
        let device = self.state.devices.get(device_id)?;
        let mut rooms: BTreeMap<String, RoomBest> = BTreeMap::new();
        let mut anchors = Vec::new();

        for scanner in &self.config.scanners {
            let key = normalize_scanner_id(&scanner.id);
            let Some(&seen) = device.seen.get(&key) else {
                continue;
            };
            if at_secs.saturating_sub(seen) > self.config.stale_after_secs {
                continue;
            }
            let Some(&distance) = device.distances.get(&key) else {
                continue;
            };
            if let Some(point) = scanner.position_m {
                if point.is_finite() {
                    anchors.push((point, distance));
                }
            }
            let entry = rooms
                .entry(scanner.room.clone())
                .or_insert_with(|| RoomBest {
                    distance,
                    scanner: scanner.id.clone(),
                    support: 0,
                });
            if distance < entry.distance {
                entry.distance = distance;
                entry.scanner = scanner.id.clone();
            }
            entry.support = entry.support.saturating_add(1);
        }

        if rooms.is_empty() {
            None
        } else {
            Some(RoomAnalysis { rooms, anchors })
        }
    }

    fn evaluate_device(&mut self, device_id: &str, at_secs: u64, effects: &mut Vec<RoomEffect>) {
        let Some(analysis) = self.room_analysis(device_id, at_secs) else {
            self.expire_device(device_id, effects);
            return;
        };

        let mut rooms_iterator = analysis.rooms.iter();
        let Some((first_room, first_best)) = rooms_iterator.next() else {
            self.expire_device(device_id, effects);
            return;
        };
        let mut best_room = first_room.clone();
        let mut best_distance = first_best.distance;
        for (room, best) in rooms_iterator {
            if best.distance < best_distance {
                best_room = room.clone();
                best_distance = best.distance;
            }
        }

        let position = math::multilaterate(&analysis.anchors);
        let dwell_secs = self.config.dwell_secs;
        let margin_m = self.config.distance_margin_m;
        let max_distance_m = self.config.max_distance_m;
        let path = self.device_path(device_id);

        let Some(device) = self.state.devices.get_mut(device_id) else {
            return;
        };

        if matches!(device.mount, MountState::Unmounted) {
            device.mount = MountState::Mounted {
                assignment: RoomAssignment::Unlocated,
                emitted: None,
            };
            effects.push(RoomEffect::MountThing {
                path: path.clone(),
                schemas: vec![RoomSchema::PresenceRoom],
                device: Some(device_id.to_string()),
            });
        }
        let MountState::Mounted {
            assignment,
            emitted,
        } = &mut device.mount
        else {
            return;
        };
        *assignment = assignment.choose(
            &analysis,
            best_room,
            best_distance,
            margin_m,
            dwell_secs,
            at_secs,
        );
        let assigned = assignment.room().map(str::to_owned);
        let second_best = second_best_distance(&analysis.rooms, assigned.as_deref());
        let (distance_m, nearest_scanner, confidence) = match assigned
            .as_deref()
            .and_then(|room| analysis.rooms.get(room))
        {
            Some(best) => (
                Some(best.distance),
                Some(best.scanner.clone()),
                math::room_confidence(
                    best.distance,
                    second_best,
                    best.support,
                    max_distance_m,
                    margin_m,
                ),
            ),
            None => (None, None, 0.0),
        };

        device.distance_m = distance_m;
        device.nearest_scanner = nearest_scanner.clone();
        device.confidence = confidence;
        device.position_m = position;

        let payload = PresenceRoomPayload {
            device: device_id.to_string(),
            located: assigned.is_some(),
            room: assigned,
            distance_m: distance_m.map(|value| math::round_to(value, 2)),
            confidence: math::round_to(confidence, 3),
            nearest_scanner,
        };

        let should_emit = match emitted.as_ref() {
            None => true,
            Some(previous) => {
                previous.located != payload.located
                    || previous.room != payload.room
                    || previous.nearest_scanner != payload.nearest_scanner
                    || math::differs_by_more_than(
                        previous.distance_m,
                        payload.distance_m,
                        PRESENCE_DISTANCE_EPSILON_M,
                    )
                    || math::differs_by_more_than(
                        Some(previous.confidence),
                        Some(payload.confidence),
                        PRESENCE_CONFIDENCE_EPSILON,
                    )
            }
        };

        if should_emit {
            *emitted = Some(payload.clone());
            effects.push(RoomEffect::EmitPresence { path, payload });
        }
    }

    fn expire_device(&mut self, device_id: &str, effects: &mut Vec<RoomEffect>) {
        let path = self.device_path(device_id);
        let Some(device) = self.state.devices.get_mut(device_id) else {
            return;
        };
        device.clear_fix();
        device.distances.clear();
        device.seen.clear();
        device.filters.clear();

        let MountState::Mounted {
            assignment,
            emitted,
        } = &mut device.mount
        else {
            return;
        };
        if matches!(assignment, RoomAssignment::Unlocated) && emitted.is_some() {
            return;
        }
        *assignment = RoomAssignment::Unlocated;
        let payload = PresenceRoomPayload {
            device: device_id.to_string(),
            located: false,
            room: None,
            distance_m: None,
            confidence: 0.0,
            nearest_scanner: None,
        };
        if emitted.as_ref() != Some(&payload) {
            *emitted = Some(payload.clone());
            effects.push(RoomEffect::EmitPresence { path, payload });
        }
    }

    fn refresh_rooms(&mut self, at_secs: u64, effects: &mut Vec<RoomEffect>) {
        let mut updates: Vec<(String, RoomOccupancyPayload)> = Vec::new();
        for (room, state) in &self.state.rooms {
            let mut occupants: Vec<String> = self
                .state
                .devices
                .values()
                .filter(|device| {
                    device.assigned_room() == Some(room.as_str())
                        && device.last_seen_secs.is_some_and(|last| {
                            at_secs.saturating_sub(last) <= self.config.stale_after_secs
                        })
                })
                .map(|device| device.id.clone())
                .collect();
            occupants.sort();
            let payload = RoomOccupancyPayload {
                room: room.clone(),
                occupied: !occupants.is_empty(),
                occupant_count: u32::try_from(occupants.len()).unwrap_or(u32::MAX),
                occupants,
            };
            if state.emitted.as_ref() != Some(&payload) {
                updates.push((room.clone(), payload));
            }
        }

        for (room, summary) in updates {
            if let Some(state) = self.state.rooms.get_mut(&room) {
                state.occupancy = summary.clone();
                state.emitted = Some(summary.clone());
            }
            effects.push(RoomEffect::EmitRoomOccupancy {
                path: self.room_path(&room),
                occupancy: OccupancyState {
                    occupied: summary.occupied,
                },
                summary,
            });
        }
    }
}

/// Normalizes a path prefix: root becomes empty, every other prefix loses trailing slashes.
fn normalize_base(raw: &str) -> String {
    if raw == "/" {
        String::new()
    } else {
        raw.trim_end_matches('/').to_string()
    }
}

/// Normalizes a configured scanner identifier for use as a map key.
fn normalize_scanner_id(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Returns the closest distance among rooms other than `excluded`.
fn second_best_distance(rooms: &BTreeMap<String, RoomBest>, excluded: Option<&str>) -> Option<f64> {
    let mut best: Option<f64> = None;
    for (room, stats) in rooms {
        if excluded == Some(room.as_str()) {
            continue;
        }
        best = Some(match best {
            Some(current) => current.min(stats.distance),
            None => stats.distance,
        });
    }
    best
}

/// The fixed-size device table is never grown by an incoming advertisement.
pub const fn max_tracked_devices() -> usize {
    MAX_DEVICES
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RoomPresenceConfig, ScannerConfig, TrackedDevice};
    use crate::math::RssiSmoothing;

    const ADDRESS: &str = "AA:BB:CC:DD:EE:01";

    fn scanner(id: &str, room: &str, x: f64, y: f64) -> ScannerConfig {
        ScannerConfig::new(id, room).with_position_m(x, y)
    }

    fn config() -> RoomPresenceConfig {
        RoomPresenceConfig {
            scanners: vec![
                scanner("scanner-kitchen", "kitchen", 0.0, 0.0),
                scanner("scanner-hall", "hall", 5.0, 0.0),
                scanner("scanner-office", "office", 5.0, 5.0),
            ],
            devices: vec![TrackedDevice::new("phone").with_address(ADDRESS)],
            smoothing: RssiSmoothing::Ewma { alpha: 1.0 },
            stale_after_secs: 30,
            dwell_secs: 3,
            distance_margin_m: 0.8,
            max_distance_m: 100.0,
        }
    }

    fn reduce(config: RoomPresenceConfig, steps: &[(&str, i16, u64)]) -> RoomPresenceReducer {
        let mut reducer = RoomPresenceReducer::new("/room-presence", config).expect("valid");
        for (scanner_id, rssi, at_secs) in steps {
            for output in reducer.reduce(RoomInput::Advertisement(RoomObservation {
                address: Some(normalize_address(ADDRESS).expect("normalizes")),
                irk_tag: None,
                scanner: (*scanner_id).to_string(),
                rssi_dbm: *rssi,
                at_secs: *at_secs,
            })) {
                assert!(matches!(
                    output,
                    RoomEffect::MountThing { .. }
                        | RoomEffect::EmitPresence { .. }
                        | RoomEffect::EmitRoomOccupancy { .. }
                ));
            }
        }
        reducer
    }

    #[test]
    fn failed_mount_discards_the_fix_and_retries_with_a_fresh_publication() {
        let mut reducer = reduce(config(), &[("scanner-kitchen", -55, 10)]);
        reducer.reduce(RoomInput::Forget {
            device: "phone".into(),
        });
        let device = &reducer.state().devices["phone"];
        assert!(matches!(device.mount, MountState::Unmounted));
        assert!(!device.located());
        assert!(device.distance_m.is_none());
        let effects = reducer.reduce(RoomInput::Tick { at_secs: 11 });
        assert!(matches!(
            effects.first(),
            Some(RoomEffect::MountThing { .. })
        ));
        assert!(effects
            .iter()
            .any(|e| matches!(e,RoomEffect::EmitPresence {payload,..} if payload.located)));
    }

    #[test]
    fn first_fix_assigns_the_nearest_room_and_emits_occupancy() {
        let reducer = reduce(config(), &[("scanner-kitchen", -55, 10)]);
        let device = reducer.state().devices.get("phone").expect("tracked");
        assert_eq!(device.assigned_room(), Some("kitchen"));
        assert!(device.located());
        assert!(device.distance_m.is_some());
        let kitchen = reducer.state().rooms.get("kitchen").expect("room exists");
        assert!(kitchen.occupancy.occupied);
        assert_eq!(kitchen.occupancy.occupants, vec!["phone".to_string()]);
    }

    #[test]
    fn a_challenger_must_beat_the_margin_and_the_dwell() {
        let mut reducer = reduce(config(), &[("scanner-kitchen", -55, 10)]);
        assert_eq!(
            reducer
                .state()
                .devices
                .get("phone")
                .and_then(|d| d.assigned_room().map(str::to_owned)),
            Some("kitchen".to_string())
        );

        // Hall is only a little closer: the margin keeps the device in the kitchen.
        for at_secs in [11u64, 12, 13, 14, 15] {
            reducer.reduce(RoomInput::Advertisement(RoomObservation {
                address: Some(normalize_address(ADDRESS).expect("normalizes")),
                irk_tag: None,
                scanner: "scanner-kitchen".to_string(),
                rssi_dbm: -60,
                at_secs,
            }));
            reducer.reduce(RoomInput::Advertisement(RoomObservation {
                address: Some(normalize_address(ADDRESS).expect("normalizes")),
                irk_tag: None,
                scanner: "scanner-hall".to_string(),
                rssi_dbm: -58,
                at_secs,
            }));
        }
        assert_eq!(
            reducer
                .state()
                .devices
                .get("phone")
                .and_then(|d| d.assigned_room().map(str::to_owned)),
            Some("kitchen".to_string()),
            "a small advantage must not move the device"
        );

        // Hall now clearly wins; the dwell still holds the kitchen for three seconds.
        let mut moved_at = None;
        for at_secs in 16..30u64 {
            reducer.reduce(RoomInput::Advertisement(RoomObservation {
                address: Some(normalize_address(ADDRESS).expect("normalizes")),
                irk_tag: None,
                scanner: "scanner-kitchen".to_string(),
                rssi_dbm: -90,
                at_secs,
            }));
            reducer.reduce(RoomInput::Advertisement(RoomObservation {
                address: Some(normalize_address(ADDRESS).expect("normalizes")),
                irk_tag: None,
                scanner: "scanner-hall".to_string(),
                rssi_dbm: -45,
                at_secs,
            }));
            let room = reducer
                .state()
                .devices
                .get("phone")
                .and_then(|device| device.assigned_room().map(str::to_owned));
            if room.as_deref() == Some("hall") {
                moved_at = Some(at_secs);
                break;
            }
        }
        assert_eq!(moved_at, Some(19), "the switch happens after the dwell");
        assert!(
            !reducer
                .state()
                .rooms
                .get("kitchen")
                .expect("room")
                .occupancy
                .occupied
        );
        assert!(
            reducer
                .state()
                .rooms
                .get("hall")
                .expect("room")
                .occupancy
                .occupied
        );
    }

    #[test]
    fn dwell_starts_again_when_the_challenger_disappears() {
        let mut config = config();
        config.dwell_secs = 5;
        let mut reducer = reduce(config, &[("scanner-kitchen", -80, 10)]);
        reducer.reduce(RoomInput::Advertisement(RoomObservation {
            address: Some(normalize_address(ADDRESS).expect("normalizes")),
            irk_tag: None,
            scanner: "scanner-hall".to_string(),
            rssi_dbm: -45,
            at_secs: 11,
        }));
        assert_eq!(
            reducer
                .state()
                .devices
                .get("phone")
                .and_then(|d| d.candidate_room().map(str::to_owned)),
            Some("hall".to_string())
        );
        // Kitchen becomes strong again before the dwell elapses.
        reducer.reduce(RoomInput::Advertisement(RoomObservation {
            address: Some(normalize_address(ADDRESS).expect("normalizes")),
            irk_tag: None,
            scanner: "scanner-kitchen".to_string(),
            rssi_dbm: -45,
            at_secs: 12,
        }));
        assert!(reducer
            .state()
            .devices
            .get("phone")
            .and_then(|d| d.candidate_room().map(str::to_owned))
            .is_none());
        assert_eq!(
            reducer
                .state()
                .devices
                .get("phone")
                .and_then(|d| d.assigned_room().map(str::to_owned)),
            Some("kitchen".to_string())
        );
    }

    #[test]
    fn a_stale_room_cannot_hold_a_fresh_challenger() {
        let mut reducer = reduce(
            config(),
            &[("scanner-kitchen", -55, 10), ("scanner-hall", -60, 40)],
        );
        reducer.reduce(RoomInput::Tick { at_secs: 41 });
        assert_eq!(
            reducer.state().devices["phone"].assigned_room(),
            Some("hall")
        );
    }

    #[test]
    fn a_stale_fix_expires_on_a_tick() {
        let mut reducer = reduce(config(), &[("scanner-kitchen", -55, 10)]);
        let effects = reducer.reduce(RoomInput::Tick { at_secs: 41 });
        assert!(effects.iter().any(|effect| matches!(
            effect,
            RoomEffect::EmitPresence { payload, .. } if !payload.located
        )));
        let device = reducer.state().devices.get("phone").expect("tracked");
        assert!(!device.located());
        assert!(device.assigned_room().is_none());
        assert!(
            !reducer
                .state()
                .rooms
                .get("kitchen")
                .expect("room")
                .occupancy
                .occupied
        );
    }

    #[test]
    fn an_unknown_device_never_creates_state() {
        let mut reducer = RoomPresenceReducer::new("/room-presence", config()).expect("valid");
        let effects = reducer.reduce(RoomInput::Advertisement(RoomObservation {
            address: Some("112233445566".to_string()),
            irk_tag: None,
            scanner: "scanner-kitchen".to_string(),
            rssi_dbm: -50,
            at_secs: 1,
        }));
        assert!(!effects
            .iter()
            .any(|effect| matches!(effect, RoomEffect::MountThing { .. })));
        assert!(!reducer
            .state()
            .devices
            .get("phone")
            .expect("tracked")
            .located());
    }

    #[test]
    fn an_irk_tag_alone_locates_a_rotating_address() {
        let mut config = config();
        config.devices = vec![TrackedDevice::new("phone").with_irk_tag("TAG-7")];
        let mut reducer = RoomPresenceReducer::new("/room-presence", config).expect("valid");
        reducer.reduce(RoomInput::Advertisement(RoomObservation {
            address: Some("010203040506".to_string()),
            irk_tag: Some("tag-7".to_string()),
            scanner: "scanner-kitchen".to_string(),
            rssi_dbm: -50,
            at_secs: 1,
        }));
        assert_eq!(
            reducer
                .state()
                .devices
                .get("phone")
                .and_then(|d| d.assigned_room().map(str::to_owned)),
            Some("kitchen".to_string())
        );
    }

    #[test]
    fn three_anchors_produce_a_position() {
        let reducer = reduce(
            config(),
            &[
                ("scanner-kitchen", -50, 10),
                ("scanner-hall", -70, 10),
                ("scanner-office", -75, 10),
            ],
        );
        let device = reducer.state().devices.get("phone").expect("tracked");
        assert!(device.position_m.is_some());
    }

    #[test]
    fn replaying_the_same_walk_is_deterministic() {
        let steps = [
            ("scanner-kitchen", -55, 1),
            ("scanner-hall", -75, 2),
            ("scanner-office", -85, 3),
            ("scanner-kitchen", -60, 4),
            ("scanner-hall", -50, 5),
            ("scanner-hall", -45, 6),
            ("scanner-office", -40, 7),
        ];
        let mut first = RoomPresenceReducer::new("/p", config()).expect("valid");
        let mut second = RoomPresenceReducer::new("/p", config()).expect("valid");
        for (scanner_id, rssi, at_secs) in steps {
            let observation = RoomObservation {
                address: Some(normalize_address(ADDRESS).expect("normalizes")),
                irk_tag: None,
                scanner: scanner_id.to_string(),
                rssi_dbm: rssi,
                at_secs,
            };
            assert_eq!(
                first.reduce(RoomInput::Advertisement(observation.clone())),
                second.reduce(RoomInput::Advertisement(observation))
            );
        }
        assert_eq!(first.state(), second.state());
    }
}
