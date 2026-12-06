//! Deterministic simulation of the house: tick-driven drift and request handling.
//!
//! Nothing here reads the clock or a global RNG. Drift is a pure function of a tick
//! counter plus a seeded xorshift64\* PRNG, so a run is reproducible and unit tests
//! never flake.

use serde_json::{json, Value};
use totem_core::{CoreError, EventBus, Path, PrincipalId, SchemaName, ThingId};

use crate::devices::{
    blueprint, BlindState, CoverState, CoverTarget, DeviceBlueprint, DeviceKind, DeviceState, Room,
    SecurityState, HEALTH_PATH,
};
use crate::schemas;

/// Small deterministic xorshift64\* PRNG (seeded; never used for secrets).
#[derive(Debug, Clone)]
pub struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    /// Creates a PRNG from `seed` (zero is remapped so the generator cannot lock up).
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    /// Returns the next 64-bit value.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Returns a value in `[0.0, 1.0)`.
    pub fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Returns `true` with probability `1 / n` (deterministic).
    pub fn one_in(&mut self, n: u64) -> bool {
        n > 0 && self.next_u64().is_multiple_of(n)
    }
}

/// One mounted simulated device.
#[derive(Debug, Clone)]
pub struct SimDevice {
    /// Absolute Totem path.
    pub path: Path,
    /// Immutable identity assigned when the device was mounted.
    pub thing_id: Option<ThingId>,
    /// Room, or `None` for the extra weather/energy Things.
    pub room: Option<Room>,
    /// Generic display name.
    pub display_name: &'static str,
    /// Simulation behaviour.
    pub kind: DeviceKind,
    /// State schemas emitted by this device.
    pub emitted: Vec<SchemaName>,
    /// Request schemas answered by this device.
    pub accepted: Vec<SchemaName>,
    /// Mutable simulated state.
    pub state: DeviceState,
}

/// A state Fact the simulation wants published.
#[derive(Debug, Clone)]
pub struct Emission {
    /// Target Thing.
    pub thing_id: ThingId,
    /// Path the Fact is published on.
    pub path: Path,
    /// State schema.
    pub schema: SchemaName,
    /// Contract payload.
    pub payload: Value,
}

/// Result of applying a validated request.
#[derive(Debug, Clone)]
pub struct Applied {
    /// State schema describing the new device state.
    pub schema: SchemaName,
    /// Contract payload for `schema`.
    pub payload: Value,
}

/// Why a request could not be applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    /// The path is not a simulated device.
    UnknownDevice(String),
    /// The device does not accept this request schema.
    UnsupportedSchema(String),
    /// The payload was missing a field, had the wrong type, or was out of range.
    InvalidPayload(String),
}

impl RequestError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            RequestError::UnknownDevice(_) => "unknown_device",
            RequestError::UnsupportedSchema(_) => "unsupported_schema",
            RequestError::InvalidPayload(_) => "invalid_payload",
        }
    }

    /// Human-readable message.
    pub fn message(&self) -> String {
        match self {
            RequestError::UnknownDevice(p) => format!("no simulated device at '{p}'"),
            RequestError::UnsupportedSchema(s) => {
                format!("device does not accept request schema '{s}'")
            }
            RequestError::InvalidPayload(m) => m.clone(),
        }
    }
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

/// The whole simulated house: mounted devices, a tick counter and a seeded PRNG.
#[derive(Debug)]
pub struct SimulatedHouse {
    devices: Vec<SimDevice>,
    health: Option<(Path, ThingId)>,
    tick_count: u64,
    rng: XorShift64,
    last_emitted: std::collections::HashMap<(ThingId, SchemaName), Value>,
}

impl SimulatedHouse {
    /// Builds the house from [`blueprint`] without mounting anything on a bus.
    pub fn new(seed: u64) -> Self {
        let devices = blueprint()
            .into_iter()
            .map(|bp: DeviceBlueprint| SimDevice {
                path: bp.path,
                thing_id: None,
                room: bp.room,
                display_name: bp.display_name,
                kind: bp.kind,
                emitted: bp.emitted,
                accepted: bp.accepted,
                state: bp.initial,
            })
            .collect();
        Self {
            devices,
            health: None,
            tick_count: 0,
            rng: XorShift64::new(seed),
            last_emitted: std::collections::HashMap::new(),
        }
    }

    /// Mounts every device (and the adapter's own health Thing) on `bus`, recording
    /// `owner` as the authoritative owner so the house adapter may answer requests.
    pub fn mount(&mut self, bus: &EventBus, owner: &PrincipalId) -> Result<(), CoreError> {
        for device in &mut self.devices {
            // Like every integration on the hub, a device takes requests on the schema it
            // reports (`switch@1`, `lock@1`, `cover@1`), so scenes can keep it and routines
            // can set it. The `*.request@1` forms stay for clients that send them.
            let mut accepted = device.accepted.clone();
            for request in &device.accepted {
                if let Ok(state) = state_schema_for_request(request) {
                    if device.emitted.contains(&state) && !accepted.contains(&state) {
                        accepted.push(state);
                    }
                }
            }
            let thing_id = bus.paths().register_owned(
                device.path.clone(),
                device.emitted.clone(),
                accepted,
                owner.clone(),
            )?;
            device.thing_id = Some(thing_id);
        }
        let health_path = Path::new(HEALTH_PATH)?;
        let health_id = bus.paths().register_owned(
            health_path.clone(),
            vec![SchemaName::adapter_health()],
            Vec::new(),
            owner.clone(),
        )?;
        self.health = Some((health_path, health_id));
        Ok(())
    }

    /// Returns every mounted device.
    pub fn devices(&self) -> &[SimDevice] {
        &self.devices
    }

    /// Returns the adapter's own health Thing, if mounted.
    pub fn health_thing(&self) -> Option<(Path, ThingId)> {
        self.health.clone()
    }

    /// Number of Things mounted inside the five rooms.
    pub fn room_thing_count(&self) -> usize {
        self.devices.iter().filter(|d| d.room.is_some()).count()
    }

    /// Number of extra Things mounted outside the rooms (weather, energy).
    pub fn extra_thing_count(&self) -> usize {
        self.devices.iter().filter(|d| d.room.is_none()).count()
    }

    /// Total number of simulated device Things (rooms plus extras).
    pub fn thing_count(&self) -> usize {
        self.devices.len()
    }

    /// Distinct rooms that currently hold at least one device.
    pub fn rooms_present(&self) -> Vec<Room> {
        let mut rooms: Vec<Room> = self.devices.iter().filter_map(|d| d.room).collect();
        rooms.sort();
        rooms.dedup();
        rooms
    }

    /// Number of devices in `room`.
    pub fn devices_in(&self, room: Room) -> usize {
        self.devices.iter().filter(|d| d.room == Some(room)).count()
    }

    /// Number of completed simulation ticks.
    pub fn ticks(&self) -> u64 {
        self.tick_count
    }

    /// Returns the current state of every device without advancing the simulation.
    pub fn snapshot(&self) -> Vec<Emission> {
        let mut out = Vec::with_capacity(self.devices.len() * 2);
        for device in &self.devices {
            let Some(thing_id) = device.thing_id else {
                continue;
            };
            for schema in &device.emitted {
                if let Some(payload) = payload_for(schema, &device.state) {
                    out.push(Emission {
                        thing_id,
                        path: device.path.clone(),
                        schema: schema.clone(),
                        payload,
                    });
                }
            }
        }
        out
    }

    /// Advances the simulation by one tick and returns every state Fact to publish.
    pub fn tick(&mut self) -> Vec<Emission> {
        self.tick_count = self.tick_count.wrapping_add(1);
        let tick = self.tick_count;
        let Self { devices, rng, .. } = self;
        for device in devices.iter_mut() {
            advance(device, tick, rng);
        }
        self.snapshot()
    }

    /// Advances the simulation by one tick and returns only state Facts whose payload
    /// changed meaningfully since the last published value (deadband for noisy analog
    /// sensors so temperature/humidity/power jitter does not flood the Timeline every second).
    pub fn tick_changed(&mut self) -> Vec<Emission> {
        let all = self.tick();
        let mut changed = Vec::new();
        for emission in all {
            let key = (emission.thing_id, emission.schema.clone());
            let should_emit = match self.last_emitted.get(&key) {
                None => true,
                Some(prev) => payload_changed_meaningfully(&emission.schema, prev, &emission.payload),
            };
            if should_emit {
                self.last_emitted.insert(key, emission.payload.clone());
                changed.push(emission);
            }
        }
        changed
    }

    /// Records the initial snapshot into `last_emitted` and returns every initial state Fact.
    pub fn initial_snapshot(&mut self) -> Vec<Emission> {
        let all = self.snapshot();
        for emission in &all {
            self.last_emitted.insert(
                (emission.thing_id, emission.schema.clone()),
                emission.payload.clone(),
            );
        }
        all
    }

    /// Validates and applies a request, mutating the simulated device.
    ///
    /// Returns the state schema and payload describing the new device state; the
    /// caller publishes it both as the correlated Response and as a retained Fact.
    pub fn apply_request(
        &mut self,
        path: &Path,
        schema: &SchemaName,
        payload: &Value,
    ) -> Result<Applied, RequestError> {
        let index = self
            .devices
            .iter()
            .position(|d| &d.path == path)
            .ok_or_else(|| RequestError::UnknownDevice(path.to_string()))?;
        let canonical = normalize_request_schema(schema);
        if !self.devices[index].accepted.contains(&canonical) {
            return Err(RequestError::UnsupportedSchema(schema.to_string()));
        }
        {
            let device = &mut self.devices[index];
            apply_to_device(device, schema, &canonical, payload)?;
        }
        let device = &self.devices[index];
        let state_schema = state_schema_for_request(&canonical)?;
        let payload = payload_for(&state_schema, &device.state).ok_or_else(|| {
            RequestError::InvalidPayload(format!(
                "device '{}' cannot project state schema '{state_schema}'",
                device.path
            ))
        })?;
        if let Some(thing_id) = device.thing_id {
            self.last_emitted
                .insert((thing_id, state_schema.clone()), payload.clone());
        }
        Ok(Applied {
            schema: state_schema,
            payload,
        })
    }
}

fn payload_changed_meaningfully(schema: &SchemaName, prev: &Value, next: &Value) -> bool {
    if prev == next {
        return false;
    }
    let delta_exceeds = |key: &str, threshold: f64| -> bool {
        match (
            prev.get(key).and_then(Value::as_f64),
            next.get(key).and_then(Value::as_f64),
        ) {
            (Some(a), Some(b)) => (a - b).abs() >= threshold,
            _ => prev.get(key) != next.get(key),
        }
    };
    match schema.as_str() {
        "temperature@1" => delta_exceeds("celsius", 0.3),
        "humidity@1" => delta_exceeds("percent", 2.0),
        "thermostat@1" => {
            prev.get("current_mode") != next.get("current_mode")
                || prev.get("target_mode") != next.get("target_mode")
                || prev.get("target_temp") != next.get("target_temp")
                || prev.get("display_units") != next.get("display_units")
                || prev.get("cooling_threshold") != next.get("cooling_threshold")
                || prev.get("heating_threshold") != next.get("heating_threshold")
                || prev.get("target_humidity") != next.get("target_humidity")
                || delta_exceeds("humidity", 2.0)
                || delta_exceeds("current_temp", 0.3)
        }
        "weather@1" => {
            prev.get("condition") != next.get("condition")
                || delta_exceeds("temperature_celsius", 0.5)
                || delta_exceeds("humidity_percent", 3.0)
                || delta_exceeds("wind_kph", 2.0)
        }
        "energy@1" => delta_exceeds("power_watts", 40.0) || delta_exceeds("energy_kwh", 0.1),
        _ => true,
    }
}

fn normalize_request_schema(schema: &SchemaName) -> SchemaName {
    if schema.family().ends_with(".request") {
        return schema.clone();
    }
    let (_, major) = schema.as_str().split_once('@').unwrap_or(("", "1"));
    let candidate = format!("{}.request@{major}", schema.family());
    SchemaName::parse(&candidate).unwrap_or_else(|_| schema.clone())
}

fn state_schema_for_request(request: &SchemaName) -> Result<SchemaName, RequestError> {
    let family = request.family();
    let Some(state_family) = family.strip_suffix(".request") else {
        return Err(RequestError::UnsupportedSchema(request.to_string()));
    };
    SchemaName::parse(format!("{state_family}@{}", request.major()))
        .map_err(|err| RequestError::InvalidPayload(err.to_string()))
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Converts Kelvin to mireds (HAP `ColorTemperature` unit).
pub fn mireds_from_kelvin(kelvin: u32) -> u32 {
    if kelvin == 0 {
        return 500;
    }
    (1_000_000u32 / kelvin).clamp(140, 500)
}

/// Converts mireds to Kelvin.
pub fn kelvin_from_mireds(mireds: u32) -> u32 {
    if mireds == 0 {
        return 2000;
    }
    (1_000_000u32 / mireds).clamp(1000, 10_000)
}

/// Projects a device state onto the contract payload of one state schema.
pub fn payload_for(schema: &SchemaName, s: &DeviceState) -> Option<Value> {
    let value = match schema.as_str() {
        "switch@1" => json!({ "on": s.on }),
        "brightness@1" => json!({ "level": s.level }),
        // The `color@1` contract counts saturation from 0.0 to 1.0.
        "color@1" => json!({ "hue": round2(s.hue), "saturation": round2(s.saturation / 100.0) }),
        "color_temp@1" => json!({
            "kelvin": s.kelvin,
            "mireds": mireds_from_kelvin(s.kelvin),
        }),
        "temperature@1" => json!({ "celsius": round2(s.celsius) }),
        "humidity@1" => json!({ "percent": round2(s.humidity) }),
        "motion@1" | "smoke@1" | "co@1" | "leak@1" => json!({ "detected": s.detected }),
        "occupancy@1" => json!({ "occupied": s.occupied }),
        "contact@1" => json!({ "state": if s.open { 1 } else { 0 }, "open": s.open }),
        // While it moves a lock is still where it was: `locked` and `current_state` keep saying
        // so, `target_state` says where it is going, and `state` says it is on its way.
        "lock@1" => json!({
            "locked": s.locked,
            "current_state": if s.locked { 1 } else { 0 },
            "target_state": if s.lock_target { 1 } else { 0 },
            "state": match (s.lock_pending, s.lock_target, s.locked) {
                (true, true, _) => "locking",
                (true, false, _) => "unlocking",
                (false, _, true) => "locked",
                (false, _, false) => "unlocked",
            },
        }),
        "thermostat@1" => json!({
            "current_mode": thermostat_current_mode(s),
            "target_mode": s.target_mode,
            "current_temp": round2(s.celsius),
            "target_temp": round2(s.target_temp),
            "current_celsius": round2(s.celsius),
            "target_celsius": round2(s.target_temp),
            "display_units": s.display_units,
            "humidity": round2(s.humidity),
            "cooling_threshold": round2(s.cooling_threshold),
            "heating_threshold": round2(s.heating_threshold),
            "target_humidity": round2(s.target_humidity),
        }),
        "cover@1" => json!({
            "position": round2(s.position),
            "state": s.cover_state.as_str(),
            "obstructed": s.obstructed,
            "target_state": s.cover_target.as_str(),
        }),
        // The `blind@1` contract: fractions from 0.0 fully closed to 1.0 fully open.
        "blind@1" => json!({
            "position": f64::from(s.blind_position) / 100.0,
            "target_position": f64::from(s.blind_target) / 100.0,
            "state": s.blind_state.as_str(),
            "horizontal_tilt": s.tilt,
            "target_horizontal_tilt": s.tilt_target,
            "vertical_tilt": s.vertical_tilt,
            "target_vertical_tilt": s.vertical_tilt_target,
        }),
        "fan@1" => json!({
            "on": s.on,
            "speed": s.speed,
            "current_state": if s.on { "blowing" } else { "inactive" },
            "target_state": s.fan_auto,
            "rotation_direction": s.direction,
            "swing_mode": u8::from(s.swing),
            "lock_physical_controls": s.child_lock,
        }),
        "outlet@1" => json!({ "on": s.on, "in_use": s.in_use }),
        "security_system@1" => json!({
            "state": s.security_state.as_str(),
            "target_state": s.security_target.as_str(),
        }),
        "battery@1" => json!({
            "level": s.battery_level,
            "charging": s.charging,
            "low": s.battery_level <= 20,
        }),
        "weather@1" => json!({
            "temperature_celsius": round2(s.celsius),
            "humidity_percent": round2(s.humidity),
            "wind_kph": round2(s.wind_kph),
            "pressure_hpa": round2(s.pressure_hpa),
            "condition": weather_condition(s),
        }),
        "energy@1" => json!({
            "power_watts": round2(s.power_watts),
            "energy_kwh": round2(s.energy_kwh),
            "voltage_v": 230.0,
        }),
        _ => return None,
    };
    Some(value)
}

fn thermostat_current_mode(s: &DeviceState) -> u8 {
    if s.target_mode == 0 {
        return 0;
    }
    let delta = s.target_temp - s.celsius;
    if delta > 0.2 {
        1
    } else if delta < -0.2 {
        2
    } else {
        0
    }
}

fn weather_condition(s: &DeviceState) -> &'static str {
    if s.humidity > 70.0 {
        "rain"
    } else if s.wind_kph > 12.0 {
        "windy"
    } else if s.celsius < 5.0 {
        "cold"
    } else {
        "clear"
    }
}

fn advance(device: &mut SimDevice, tick: u64, rng: &mut XorShift64) {
    let has_battery = device.emitted.iter().any(|s| s == &schemas::battery());
    match device.kind {
        DeviceKind::Dimmer
        | DeviceKind::ColorBulb
        | DeviceKind::ColorTempBulb
        | DeviceKind::Switch
        | DeviceKind::Fan => {}
        DeviceKind::Outlet => {
            if rng.one_in(25) {
                device.state.in_use = !device.state.in_use;
            }
        }
        DeviceKind::Thermostat => {
            let ambient = 19.0;
            let goal = if device.state.target_mode == 0 {
                ambient
            } else {
                device.state.target_temp
            };
            device.state.celsius +=
                (goal - device.state.celsius) * 0.25 + (rng.unit() - 0.5) * 0.04;
        }
        DeviceKind::ClimateSensor => {
            let wander = 21.0 + 1.6 * ((tick as f64) / 45.0).sin();
            device.state.celsius +=
                (wander - device.state.celsius) * 0.05 + (rng.unit() - 0.5) * 0.04;
            device.state.humidity = (device.state.humidity
                + (rng.unit() - 0.5) * 0.6
                + (45.0 - device.state.humidity) * 0.02)
                .clamp(20.0, 80.0);
        }
        DeviceKind::MotionSensor => {
            transient(&mut device.state, rng, 11, 2);
        }
        DeviceKind::OccupancySensor => {
            if rng.one_in(40) {
                device.state.occupied = !device.state.occupied;
            }
        }
        DeviceKind::ContactSensor => {
            if rng.one_in(30) {
                device.state.open = !device.state.open;
            }
        }
        DeviceKind::SmokeSensor | DeviceKind::CoSensor | DeviceKind::LeakSensor => {
            transient(&mut device.state, rng, 120, 2);
        }
        DeviceKind::GarageDoor => advance_cover(&mut device.state, rng),
        DeviceKind::DoorLock => {
            if device.state.lock_pending {
                device.state.lock_pending = false;
                device.state.locked = device.state.lock_target;
            }
        }
        DeviceKind::SecuritySystem => advance_security(&mut device.state),
        DeviceKind::Blinds => advance_blinds(&mut device.state),
        DeviceKind::Weather => {
            let t = tick as f64;
            device.state.celsius = 14.0 + 3.0 * (t / 120.0).sin() + (rng.unit() - 0.5) * 0.1;
            device.state.humidity = (62.0 + 8.0 * (t / 150.0).cos()).clamp(0.0, 100.0);
            device.state.wind_kph =
                (9.0 + 5.0 * (t / 70.0).sin() + (rng.unit() - 0.5) * 1.5).max(0.0);
            device.state.pressure_hpa = 1014.0 + 4.0 * (t / 200.0).sin();
        }
        DeviceKind::Energy => {
            let base = 420.0 + 180.0 * ((tick as f64) / 90.0).sin();
            device.state.power_watts = (base + (rng.unit() - 0.5) * 40.0).max(50.0);
            // Assumes a nominal one-second tick.
            device.state.energy_kwh += device.state.power_watts / 1000.0 / 3600.0;
        }
    }

    if has_battery {
        advance_battery(&mut device.state, tick);
    }
}

fn transient(state: &mut DeviceState, rng: &mut XorShift64, one_in: u64, hold: u32) {
    if state.detected {
        if state.hold_ticks == 0 {
            state.detected = false;
        } else {
            state.hold_ticks -= 1;
        }
    } else if rng.one_in(one_in) {
        state.detected = true;
        state.hold_ticks = hold;
    }
}

fn advance_cover(state: &mut DeviceState, rng: &mut XorShift64) {
    let moving = matches!(state.cover_state, CoverState::Opening | CoverState::Closing);
    if !moving {
        state.obstructed = false;
        return;
    }
    if rng.one_in(60) {
        state.obstructed = true;
        state.cover_state = CoverState::Stopped;
        return;
    }
    match state.cover_state {
        CoverState::Opening => {
            state.position = ((state.position + 0.2) * 100.0).round() / 100.0;
            if state.position >= 1.0 {
                state.position = 1.0;
                state.cover_state = CoverState::Open;
            }
        }
        CoverState::Closing => {
            state.position = ((state.position - 0.2) * 100.0).round() / 100.0;
            if state.position <= 0.0 {
                state.position = 0.0;
                state.cover_state = CoverState::Closed;
            }
        }
        _ => {}
    }
}

fn advance_blinds(state: &mut DeviceState) {
    if state.blind_position < state.blind_target {
        state.blind_position = (state.blind_position + 10).min(state.blind_target);
        state.blind_state = if state.blind_position == state.blind_target {
            BlindState::Stopped
        } else {
            BlindState::Opening
        };
    } else if state.blind_position > state.blind_target {
        state.blind_position = state
            .blind_position
            .saturating_sub(10)
            .max(state.blind_target);
        state.blind_state = if state.blind_position == state.blind_target {
            BlindState::Stopped
        } else {
            BlindState::Closing
        };
    } else {
        state.blind_state = BlindState::Stopped;
    }
}

fn advance_security(state: &mut DeviceState) {
    if state.security_state == SecurityState::Alarm {
        if state.hold_ticks == 0 {
            state.security_state = SecurityState::Disarmed;
            state.security_target = SecurityState::Disarmed;
        } else {
            state.hold_ticks -= 1;
        }
        return;
    }
    if state.security_state != state.security_target {
        state.security_state = state.security_target;
        if state.security_state == SecurityState::Alarm {
            state.hold_ticks = 3;
        }
    }
}

fn advance_battery(state: &mut DeviceState, tick: u64) {
    if state.charging {
        state.battery_level = (state.battery_level + 2).min(100);
        if state.battery_level >= 100 {
            state.charging = false;
        }
    } else if tick.is_multiple_of(45) {
        state.battery_level = state.battery_level.saturating_sub(1);
        if state.battery_level <= 15 {
            state.charging = true;
        }
    }
}

fn field<'a>(payload: &'a Value, key: &str) -> Option<&'a Value> {
    payload.get(key).filter(|v| !v.is_null())
}

fn require_bool(payload: &Value, key: &str) -> Result<bool, RequestError> {
    field(payload, key)
        .and_then(Value::as_bool)
        .ok_or_else(|| RequestError::InvalidPayload(format!("'{key}' must be a boolean")))
}

fn optional_bool(payload: &Value, key: &str) -> Result<Option<bool>, RequestError> {
    match field(payload, key) {
        None => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| RequestError::InvalidPayload(format!("'{key}' must be a boolean"))),
    }
}

fn number(payload: &Value, key: &str) -> Result<f64, RequestError> {
    let raw = field(payload, key)
        .and_then(Value::as_f64)
        .ok_or_else(|| RequestError::InvalidPayload(format!("'{key}' must be a number")))?;
    if !raw.is_finite() {
        return Err(RequestError::InvalidPayload(format!(
            "'{key}' must be finite"
        )));
    }
    Ok(raw)
}

fn optional_number(payload: &Value, key: &str) -> Result<Option<f64>, RequestError> {
    match field(payload, key) {
        None => Ok(None),
        Some(_) => number(payload, key).map(Some),
    }
}

fn require_range(value: f64, key: &str, min: f64, max: f64) -> Result<f64, RequestError> {
    if !(min..=max).contains(&value) {
        return Err(RequestError::InvalidPayload(format!(
            "'{key}' must be within {min}..={max} (got {value})"
        )));
    }
    Ok(value)
}

fn optional_integer(payload: &Value, key: &str) -> Result<Option<i64>, RequestError> {
    match field(payload, key) {
        None => Ok(None),
        Some(v) => v
            .as_i64()
            .or_else(|| v.as_f64().filter(|f| f.fract() == 0.0).map(|f| f as i64))
            .map(Some)
            .ok_or_else(|| RequestError::InvalidPayload(format!("'{key}' must be an integer"))),
    }
}

fn require_string<'a>(payload: &'a Value, key: &str) -> Result<&'a str, RequestError> {
    field(payload, key)
        .and_then(Value::as_str)
        .ok_or_else(|| RequestError::InvalidPayload(format!("'{key}' must be a string")))
}

fn apply_to_device(
    device: &mut SimDevice,
    raw_schema: &SchemaName,
    schema: &SchemaName,
    payload: &Value,
) -> Result<(), RequestError> {
    let state = &mut device.state;
    match schema.as_str() {
        "switch.request@1" => {
            state.on = require_bool(payload, "on")?;
        }
        "brightness.request@1" => {
            let raw = number(payload, "level")?;
            let scaled = if raw_schema.as_str() == "brightness@1" && (0.0..=1.0).contains(&raw) {
                raw * 100.0
            } else {
                raw
            };
            let level = require_range(scaled, "level", 0.0, 100.0)?;
            state.level = level.round() as u8;
            if state.level > 0 {
                state.on = true;
            }
        }
        "color.request@1" => {
            let hue = optional_number(payload, "hue")?
                .map(|v| require_range(v, "hue", 0.0, 360.0))
                .transpose()?;
            let saturation = optional_number(payload, "saturation")?
                .map(|v| require_range(v, "saturation", 0.0, 1.0).map(|v| v * 100.0))
                .transpose()?;
            if hue.is_none() && saturation.is_none() {
                return Err(RequestError::InvalidPayload(
                    "color.request@1 requires 'hue' and/or 'saturation'".to_string(),
                ));
            }
            if let Some(hue) = hue {
                state.hue = hue;
            }
            if let Some(saturation) = saturation {
                state.saturation = saturation;
            }
        }
        "color_temp.request@1" => {
            let kelvin = optional_integer(payload, "kelvin")?;
            let mireds = optional_integer(payload, "mireds")?;
            if kelvin.is_none() && mireds.is_none() {
                return Err(RequestError::InvalidPayload(
                    "color_temp.request@1 requires 'kelvin' and/or 'mireds'".to_string(),
                ));
            }
            if let Some(kelvin) = kelvin {
                let kelvin = u32::try_from(kelvin).unwrap_or(0);
                state.kelvin = require_range(kelvin as f64, "kelvin", 1000.0, 10_000.0)? as u32;
            } else if let Some(mireds) = mireds {
                let mireds = u32::try_from(mireds).unwrap_or(0);
                let mireds = require_range(mireds as f64, "mireds", 100.0, 1000.0)? as u32;
                state.kelvin = kelvin_from_mireds(mireds);
            }
        }
        "lock.request@1" => {
            let locked = optional_bool(payload, "locked")?;
            let target = optional_integer(payload, "target_state")?;
            if locked.is_none() && target.is_none() {
                return Err(RequestError::InvalidPayload(
                    "lock.request@1 requires 'locked' and/or 'target_state'".to_string(),
                ));
            }
            let desired = match (locked, target) {
                (Some(b), _) => b,
                (None, Some(t)) => {
                    require_range(t as f64, "target_state", 0.0, 1.0)?;
                    t == 1
                }
                // Defensive: the `is_none()` check above already rejected this case.
                (None, None) => {
                    return Err(RequestError::InvalidPayload(
                        "lock.request@1 requires 'locked' and/or 'target_state'".to_string(),
                    ))
                }
            };
            state.lock_target = desired;
            if state.locked != desired {
                state.lock_pending = true;
            }
        }
        "thermostat.request@1" => {
            // The `thermostat@1` contract says the mode and units in words; the HomeKit
            // bridge sends HAP's numbers.
            let mode = match field(payload, "mode").and_then(Value::as_str) {
                Some(word) => Some(match word {
                    "off" => 0,
                    "heat" => 1,
                    "cool" => 2,
                    "auto" => 3,
                    other => {
                        return Err(RequestError::InvalidPayload(format!(
                            "'mode' must be off, heat, cool or auto (got \"{other}\")"
                        )))
                    }
                }),
                None => optional_integer(payload, "target_mode")?,
            };
            let temp = match optional_number(payload, "target_temp")? {
                Some(t) => Some(t),
                None => optional_number(payload, "target_celsius")?,
            };
            let units = match field(payload, "display_units").and_then(Value::as_str) {
                Some("celsius") => Some(0),
                Some("fahrenheit") => Some(1),
                Some(other) => {
                    return Err(RequestError::InvalidPayload(format!(
                        "'display_units' must be celsius or fahrenheit (got \"{other}\")"
                    )))
                }
                None => optional_integer(payload, "display_units")?,
            };
            let cooling = optional_number(payload, "cooling_threshold")?
                .map(|v| require_range(v, "cooling_threshold", 10.0, 38.0))
                .transpose()?;
            let heating = optional_number(payload, "heating_threshold")?
                .map(|v| require_range(v, "heating_threshold", 10.0, 38.0))
                .transpose()?;
            let humidity = optional_number(payload, "target_humidity")?
                .map(|v| require_range(v, "target_humidity", 0.0, 100.0))
                .transpose()?;
            if mode.is_none()
                && temp.is_none()
                && units.is_none()
                && cooling.is_none()
                && heating.is_none()
                && humidity.is_none()
            {
                return Err(RequestError::InvalidPayload(
                    "thermostat.request@1 requires 'target_mode', 'target_temp', 'display_units', \
                     'cooling_threshold', 'heating_threshold' and/or 'target_humidity'"
                        .to_string(),
                ));
            }
            if let Some(cooling) = cooling {
                state.cooling_threshold = cooling;
            }
            if let Some(heating) = heating {
                state.heating_threshold = heating;
            }
            if let Some(humidity) = humidity {
                state.target_humidity = humidity;
            }
            if let Some(mode) = mode {
                state.target_mode = require_range(mode as f64, "target_mode", 0.0, 3.0)? as u8;
            }
            if let Some(temp) = temp {
                state.target_temp = require_range(temp, "target_temp", 10.0, 38.0)?;
            }
            if let Some(units) = units {
                state.display_units = require_range(units as f64, "display_units", 0.0, 1.0)? as u8;
            }
        }
        "cover.request@1" => {
            // The `cover@1` contract is an `action` (`open`, `close`) or a `position`; a
            // `target_state` is still taken from older clients.
            if let Some(action) = field(payload, "action").and_then(Value::as_str) {
                state.cover_target = match action {
                    "open" => CoverTarget::Open,
                    "close" => CoverTarget::Closed,
                    other => {
                        return Err(RequestError::InvalidPayload(format!(
                            "a garage door opens or closes; it cannot \"{other}\""
                        )))
                    }
                };
            } else if let Some(target) = field(payload, "target_state").and_then(Value::as_str) {
                state.cover_target = match target {
                    "open" => CoverTarget::Open,
                    "closed" => CoverTarget::Closed,
                    other => {
                        return Err(RequestError::InvalidPayload(format!(
                            "'target_state' must be \"open\" or \"closed\" (got \"{other}\")"
                        )))
                    }
                };
            } else if let Some(pos) = optional_number(payload, "position")? {
                let pos = require_range(pos, "position", 0.0, 1.0)?;
                state.cover_target = if pos <= 0.01 {
                    CoverTarget::Closed
                } else {
                    CoverTarget::Open
                };
            } else {
                return Err(RequestError::InvalidPayload(
                    "'target_state' or 'position' is required".to_string(),
                ));
            }
            state.cover_state = match state.cover_target {
                CoverTarget::Open if state.position < 1.0 => CoverState::Opening,
                CoverTarget::Open => CoverState::Open,
                CoverTarget::Closed if state.position > 0.0 => CoverState::Closing,
                CoverTarget::Closed => CoverState::Closed,
            };
        }
        "blind.request@1" => {
            // Slat tilt, in degrees from -90 to 90, moves at once and may come alone.
            let tilt = optional_number(payload, "target_horizontal_tilt")?
                .map(|v| require_range(v, "target_horizontal_tilt", -90.0, 90.0))
                .transpose()?;
            let vertical = optional_number(payload, "target_vertical_tilt")?
                .map(|v| require_range(v, "target_vertical_tilt", -90.0, 90.0))
                .transpose()?;
            let hold = optional_bool(payload, "hold_position")?;
            if let Some(tilt) = tilt {
                state.tilt_target = tilt.round() as i16;
                state.tilt = state.tilt_target;
            }
            if let Some(vertical) = vertical {
                state.vertical_tilt_target = vertical.round() as i16;
                state.vertical_tilt = state.vertical_tilt_target;
            }
            if hold == Some(true) {
                state.blind_target = state.blind_position;
            }
            let moves = field(payload, "action").is_some()
                || field(payload, "position").is_some()
                || field(payload, "target_position").is_some();
            if !moves {
                if tilt.is_none() && vertical.is_none() && hold.is_none() {
                    return Err(RequestError::InvalidPayload(
                        "blind.request@1 requires 'action', 'position', 'target_position', a tilt or 'hold_position'"
                            .to_string(),
                    ));
                }
                return Ok(());
            }
            // The `blind@1` contract: `action` (`open`, `close`, `stop`) or a `position` /
            // `target_position` from 0.0 fully closed to 1.0 fully open.
            state.blind_target = match field(payload, "action").and_then(Value::as_str) {
                Some("open") => 100,
                Some("close") => 0,
                Some("stop") => state.blind_position,
                Some(other) => {
                    return Err(RequestError::InvalidPayload(format!(
                        "'action' must be open, close or stop (got \"{other}\")"
                    )))
                }
                None => {
                    let (key, raw) = match optional_number(payload, "position")? {
                        Some(position) => ("position", position),
                        None => ("target_position", number(payload, "target_position")?),
                    };
                    (require_range(raw, key, 0.0, 1.0)? * 100.0).round() as u8
                }
            };
        }
        "fan.request@1" => {
            let on = optional_bool(payload, "on")?;
            let speed = optional_number(payload, "speed")?
                .map(|v| require_range(v, "speed", 0.0, 100.0))
                .transpose()?;
            let fan_auto = optional_integer(payload, "target_state")?
                .map(|v| require_range(v as f64, "target_state", 0.0, 1.0))
                .transpose()?;
            let direction = optional_integer(payload, "rotation_direction")?
                .map(|v| require_range(v as f64, "rotation_direction", 0.0, 1.0))
                .transpose()?;
            let swing = optional_integer(payload, "swing_mode")?
                .map(|v| require_range(v as f64, "swing_mode", 0.0, 1.0))
                .transpose()?;
            let child_lock = optional_integer(payload, "lock_physical_controls")?
                .map(|v| require_range(v as f64, "lock_physical_controls", 0.0, 1.0))
                .transpose()?;
            if on.is_none()
                && speed.is_none()
                && fan_auto.is_none()
                && direction.is_none()
                && swing.is_none()
                && child_lock.is_none()
            {
                return Err(RequestError::InvalidPayload(
                    "fan.request@1 requires 'on', 'speed', 'target_state', 'rotation_direction', \
                     'swing_mode' and/or 'lock_physical_controls'"
                        .to_string(),
                ));
            }
            if let Some(value) = fan_auto {
                state.fan_auto = value as u8;
            }
            if let Some(value) = direction {
                state.direction = value as u8;
            }
            if let Some(value) = swing {
                state.swing = value >= 1.0;
            }
            if let Some(value) = child_lock {
                state.child_lock = value as u8;
            }
            if let Some(on) = on {
                state.on = on;
            }
            if let Some(speed) = speed {
                state.speed = speed.round() as u8;
            }
        }
        "outlet.request@1" => {
            state.on = require_bool(payload, "on")?;
        }
        "security_system.request@1" => {
            let target = require_string(payload, "target_state")?;
            let parsed = SecurityState::parse(target).ok_or_else(|| {
                RequestError::InvalidPayload(format!(
                    "'target_state' must be one of disarmed, armed_home, armed_away, armed_night, alarm (got \"{target}\")"
                ))
            })?;
            state.security_target = parsed;
        }
        other => {
            return Err(RequestError::UnsupportedSchema(other.to_string()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices::Room;

    fn house() -> SimulatedHouse {
        let bus = totem_core::EventBus::new("simulated-home-test");
        let mut house = SimulatedHouse::new(0x5EED);
        house
            .mount(&bus, &crate::adapter::principal())
            .expect("mounting the simulated house on a bus must succeed");
        house
    }

    fn path_of(house: &SimulatedHouse, slug: &str) -> Path {
        house
            .devices()
            .iter()
            .find(|d| d.path.as_str().ends_with(slug))
            .map(|d| d.path.clone())
            .unwrap_or_else(|| panic!("no device ending in '{slug}'"))
    }

    #[test]
    fn blueprint_covers_five_rooms_and_every_contract_schema() {
        let house = house();
        assert_eq!(house.rooms_present(), Room::ALL.to_vec());
        assert_eq!(house.room_thing_count(), 18);
        assert_eq!(house.extra_thing_count(), 2);
        assert_eq!(house.devices_in(Room::LivingRoom), 6);
        assert_eq!(house.devices_in(Room::Kitchen), 4);
        assert_eq!(house.devices_in(Room::Bedroom), 3);
        assert_eq!(house.devices_in(Room::Garage), 3);
        assert_eq!(house.devices_in(Room::Patio), 2);

        let emitted: Vec<String> = house
            .devices()
            .iter()
            .flat_map(|d| d.emitted.iter().map(|s| s.to_string()))
            .collect();
        for expected in schemas::state_schemas() {
            assert!(
                emitted.contains(&expected.name.to_string()),
                "no device emits {}",
                expected.name
            );
        }
    }

    #[test]
    fn ticks_are_deterministic_for_a_fixed_seed() {
        let mut a = house();
        let mut b = house();
        for _ in 0..40 {
            let ea = a.tick();
            let eb = b.tick();
            let pa: Vec<Value> = ea.iter().map(|e| e.payload.clone()).collect();
            let pb: Vec<Value> = eb.iter().map(|e| e.payload.clone()).collect();
            assert_eq!(pa, pb);
        }
    }

    #[test]
    fn garage_door_emits_intermediate_states_then_a_final_state() {
        let mut house = house();
        let path = path_of(&house, "garage-door");
        let applied = house
            .apply_request(
                &path,
                &schemas::name("cover.request@1"),
                &json!({ "target_state": "open" }),
            )
            .expect("cover request applies");
        assert_eq!(applied.payload["state"], "opening");

        let mut states = Vec::new();
        for _ in 0..8 {
            for emission in house.tick() {
                if emission.path == path && emission.schema == schemas::cover() {
                    states.push(emission.payload["state"].as_str().unwrap_or("").to_string());
                }
            }
        }
        assert!(states.contains(&"opening".to_string()));
        assert_eq!(states.last().map(String::as_str), Some("open"));
    }

    #[test]
    fn a_garage_door_opens_and_closes_on_the_cover_contracts_action() {
        let mut house = house();
        let path = path_of(&house, "garage-door");
        let applied = house
            .apply_request(&path, &schemas::cover(), &json!({ "action": "open" }))
            .expect("open is the cover contract");
        assert_eq!(applied.payload["state"], "opening");
        let applied = house
            .apply_request(&path, &schemas::cover(), &json!({ "action": "close" }))
            .expect("close is the cover contract");
        assert_eq!(applied.payload["state"], "closed");
    }

    #[test]
    fn a_blind_moves_to_a_fraction_of_open_and_reports_fractions() {
        let mut house = house();
        let path = path_of(&house, "blinds");
        let applied = house
            .apply_request(&path, &schemas::blind(), &json!({ "position": 0.5 }))
            .expect("a position from 0.0 to 1.0");
        assert_eq!(applied.payload["target_position"], json!(0.5));
        assert_eq!(applied.payload["position"], json!(0.4), "it starts at 40% open");
        let mut settled = None;
        for _ in 0..10 {
            for emission in house.tick() {
                if emission.path == path && emission.schema == schemas::blind() {
                    settled = Some(emission.payload.clone());
                }
            }
        }
        assert_eq!(settled.expect("the blind reports")["position"], json!(0.5));
        let applied = house
            .apply_request(&path, &schemas::blind(), &json!({ "action": "close" }))
            .expect("close");
        assert_eq!(applied.payload["target_position"], json!(0.0));
        let err = house
            .apply_request(&path, &schemas::blind(), &json!({ "position": 50 }))
            .unwrap_err();
        assert_eq!(err.code(), "invalid_payload");
    }

    #[test]
    fn every_device_takes_requests_on_the_schema_it_reports() {
        let bus = totem_core::EventBus::new("simulated-home-accepts");
        let mut house = SimulatedHouse::new(0x5EED);
        house.mount(&bus, &crate::adapter::principal()).expect("mounted");
        for device in house.devices() {
            let record = bus.paths().get(device.thing_id.expect("mounted")).expect("record");
            for accepted in &device.accepted {
                let Some(state) = accepted.family().strip_suffix(".request") else {
                    continue;
                };
                let state = schemas::name(&format!("{state}@{}", accepted.major()));
                assert!(
                    record.schemas_accepted.contains(&state),
                    "{} reports {state} but does not take it",
                    device.path
                );
            }
        }
    }

    #[test]
    fn the_alarm_is_a_protected_device_like_on_the_hub() {
        let critical = schemas::critical_schema_names();
        assert!(critical.contains(&schemas::security_system()));
        let registered = schemas::all_schemas()
            .into_iter()
            .find(|schema| schema.name == schemas::security_system())
            .expect("registered");
        assert_eq!(registered.safety, totem_core::SafetyClass::Critical);
    }

    #[test]
    fn invalid_payloads_are_rejected_without_mutating_state() {
        let mut house = house();
        let path = path_of(&house, "ceiling-lamp");
        let before = house.snapshot();
        let err = house
            .apply_request(
                &path,
                &schemas::name("brightness.request@1"),
                &json!({ "level": 250 }),
            )
            .unwrap_err();
        assert_eq!(err.code(), "invalid_payload");
        assert_eq!(house.snapshot().len(), before.len());
    }

    #[test]
    fn unsupported_request_schema_is_rejected() {
        let mut house = house();
        let path = path_of(&house, "ceiling-lamp");
        let err = house
            .apply_request(
                &path,
                &schemas::name("lock.request@1"),
                &json!({ "locked": false }),
            )
            .unwrap_err();
        assert_eq!(err.code(), "unsupported_schema");
    }

    #[test]
    fn a_moving_lock_says_it_is_unlocking_and_keeps_its_current_state_until_it_has_moved() {
        let mut house = house();
        let path = path_of(&house, "front-door-lock");
        let applied = house
            .apply_request(
                &path,
                &schemas::name("lock.request@1"),
                &json!({ "locked": false, "target_state": 0 }),
            )
            .expect("lock request applies");
        // Still locked while it moves: only the target and the word say where it is going.
        assert_eq!(applied.payload["state"], "unlocking", "{}", applied.payload);
        assert_eq!(applied.payload["locked"], true, "{}", applied.payload);
        assert_eq!(applied.payload["current_state"], 1, "{}", applied.payload);
        assert_eq!(applied.payload["target_state"], 0);

        let mut settled = None;
        for _ in 0..3 {
            for emission in house.tick() {
                if emission.path == path && emission.schema == schemas::lock() {
                    settled = Some(emission.payload.clone());
                }
            }
        }
        let settled = settled.expect("lock state emitted");
        assert_eq!(settled["locked"], false);
        assert_eq!(settled["current_state"], 0);
        assert_eq!(settled["state"], "unlocked");

        let relock = house
            .apply_request(&path, &schemas::name("lock.request@1"), &json!({ "locked": true }))
            .expect("lock request applies");
        assert_eq!(relock.payload["state"], "locking", "{}", relock.payload);
        assert_eq!(relock.payload["locked"], false, "{}", relock.payload);
    }
}
