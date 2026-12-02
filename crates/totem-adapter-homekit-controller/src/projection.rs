//! Clean-room projector from HAP `GET /accessories` JSON to normalized Totem Things.
//!
//! The projection is deliberately data-driven and bounded:
//! - Service/characteristic UUIDs are normalized from either the short uppercase
//!   hex form (`"43"`, `"F"`, `"6A"`) or the full Apple base-128-bit form
//!   (`"00000043-0000-1000-8000-0026BB765291"`), case-insensitively.
//! - Every collection is capped ([`MAX_ACCESSORIES`], [`MAX_SERVICES_PER_ACCESSORY`],
//!   [`MAX_CHARACTERISTICS_PER_SERVICE`], [`MAX_BINDINGS`]) so a hostile or broken
//!   accessory cannot exhaust Controller memory.
//! - Only *controllable/sensor* services become Things; pure metadata accessories
//!   (for example a bridge root carrying only `3E`/`A2`) are skipped.
//! - **One Thing per functional service.** An accessory with a single functional
//!   service mounts `<prefix>/<slug>`; an accessory with several (two garage
//!   doors, two locks, a light plus a switch, ...) mounts each one as
//!   `<prefix>/<slug>-svc<service_iid>`. Writes are planned per service, so one
//!   Totem Request (and one Critical `Ask`) can only ever actuate that service.
//! - Two bidirectional tables are produced: `(aid, iid) -> Thing schema` for
//!   `EVENT/1.0` push notifications and `(Path, Schema) -> HAP write` for Totem
//!   Requests.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};
use thiserror::Error;
use totem_adapter_homekit::mapper::hap_uuid;
use totem_adapter_sdk::schemas;
use totem_core::{CoreError, Path, SafetyClass, Schema, SchemaName};

/// Maximum accessories accepted from a single `GET /accessories` payload.
pub const MAX_ACCESSORIES: usize = 150;

/// Maximum services accepted per accessory.
pub const MAX_SERVICES_PER_ACCESSORY: usize = 64;

/// Maximum characteristics accepted per service.
pub const MAX_CHARACTERISTICS_PER_SERVICE: usize = 64;

/// Maximum total projected characteristic bindings across all Things.
pub const MAX_BINDINGS: usize = 4096;

/// Maximum characteristic updates honoured from one `EVENT/1.0` payload.
pub const MAX_UPDATES_PER_EVENT: usize = 512;

/// Maximum characters kept in a generated Totem path segment.
pub const MAX_SLUG_CHARS: usize = 48;

// HAP service and characteristic short UUIDs are *not* duplicated here: this
// projector reads every one of them from [`hap_uuid`], the single audited table in
// `totem-adapter-homekit`. Two historical mistakes are worth naming, because both
// were live in this file:
// - `GarageDoorOpener` is `41` (HAP R2 Section 8.9). `40` is the *legacy* `Fan`
//   service and must never be projected as a physical barrier.
// - `TargetPosition` is `7C` (HAP R2 Section 9.34). `6B` is not `TargetPosition`
//   and must never be written.

/// Lowest HAP `ColorTemperature` value this projector reads or writes (mireds).
///
/// HAP R2 pins `ColorTemperature` to `minValue 140` / `maxValue 500`; values outside
/// that range are clamped so a hostile or buggy accessory can never push a Fact
/// outside the range every Totem consumer expects.
pub const MIN_COLOR_TEMPERATURE_MIREDS: u64 = 140;

/// Highest HAP `ColorTemperature` value this projector reads or writes (mireds).
pub const MAX_COLOR_TEMPERATURE_MIREDS: u64 = 500;

/// Errors returned while projecting a HAP accessory database.
#[derive(Debug, Error)]
pub enum ProjectionError {
    #[error("invalid /accessories payload: {0}")]
    Invalid(String),

    #[error("too many accessories (max {MAX_ACCESSORIES})")]
    TooManyAccessories,

    #[error("too many services on accessory {aid} (max {MAX_SERVICES_PER_ACCESSORY})")]
    TooManyServices { aid: u64 },

    #[error(
        "too many characteristics on accessory {aid} service {iid} (max {MAX_CHARACTERISTICS_PER_SERVICE})"
    )]
    TooManyCharacteristics { aid: u64, iid: u64 },

    #[error("too many projected characteristic bindings (max {MAX_BINDINGS})")]
    TooManyBindings,

    #[error("invalid Totem path: {0}")]
    Core(#[from] CoreError),
}

/// Canonical schema name for `contact@1`.
pub fn contact() -> SchemaName {
    schema_name("contact@1")
}

/// Canonical schema name for `lock@1`.
pub fn lock() -> SchemaName {
    schema_name("lock@1")
}

/// Canonical schema name for `motion@1`.
pub fn motion() -> SchemaName {
    schema_name("motion@1")
}

/// Canonical schema name for `color@1`.
pub fn color() -> SchemaName {
    schema_name("color@1")
}

/// Canonical schema name for `fan@1`.
pub fn fan() -> SchemaName {
    schema_name("fan@1")
}

/// Canonical schema name for `outlet@1`.
pub fn outlet() -> SchemaName {
    schema_name("outlet@1")
}

/// Canonical schema name for `battery@1`.
pub fn battery() -> SchemaName {
    schema_name("battery@1")
}

/// Canonical schema name for `blind@1`.
pub fn blind() -> SchemaName {
    schema_name("blind@1")
}

/// Descriptor for `contact@1` (retained, `SafetyClass::Standard`).
pub fn contact_schema() -> Schema {
    Schema::new(
        contact(),
        json!({
            "type": "object",
            "required": ["contact", "open"],
            "properties": {
                "contact": { "type": "boolean" },
                "open": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized dry-contact state (`contact` closed, `open` ajar)")
}

/// Descriptor for `lock@1` (retained, **`SafetyClass::Critical`**).
///
/// Classified [`SafetyClass::Critical`] because unlock commands are physical
/// security actions: path-glob Grants on newly mounted Things downgrade to `Ask`.
pub fn lock_schema() -> Schema {
    Schema::new(
        lock(),
        json!({
            "type": "object",
            "required": ["locked", "state"],
            "properties": {
                "locked": { "type": "boolean" },
                "state": { "type": "integer", "minimum": 0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Critical)
    .with_description("Normalized lock mechanism state and control (SafetyClass::Critical)")
}

/// Descriptor for `motion@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `MotionSensor` service (`85`) / `MotionDetected` (`22`).
/// `motion@1` and `occupancy@1` are deliberately distinct: a motion detector reports
/// movement, an occupancy sensor reports presence.
pub fn motion_schema() -> Schema {
    Schema::new(
        motion(),
        json!({
            "type": "object",
            "required": ["detected"],
            "properties": {
                "detected": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized motion detection reading")
}

/// Descriptor for `color@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `Lightbulb` service (`43`) `Hue` (`13`, arcdegrees
/// 0..=360) and `Saturation` (`2F`, percentage 0..=100) characteristics.
pub fn color_schema() -> Schema {
    Schema::new(
        color(),
        json!({
            "type": "object",
            "properties": {
                "hue": { "type": "number", "minimum": 0.0, "maximum": 360.0 },
                "saturation": { "type": "number", "minimum": 0.0, "maximum": 100.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized hue/saturation colour state and control")
}

/// Descriptor for `fan@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `Fan` service (`B7`): `Active` (`B0`) -> `on`,
/// `RotationSpeed` (`29`, percentage 0..=100) -> `speed`.
pub fn fan_schema() -> Schema {
    Schema::new(
        fan(),
        json!({
            "type": "object",
            "properties": {
                "on": { "type": "boolean" },
                "speed": { "type": "number", "minimum": 0.0, "maximum": 100.0 }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized fan on/off and rotation speed state and control")
}

/// Descriptor for `outlet@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `Outlet` service (`47`): `On` (`25`) -> `on`,
/// `OutletInUse` (`26`) -> `in_use`. Only `on` is writable; `in_use` is read-only.
pub fn outlet_schema() -> Schema {
    Schema::new(
        outlet(),
        json!({
            "type": "object",
            "properties": {
                "on": { "type": "boolean" },
                "in_use": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized outlet power state and load detection")
}

/// Descriptor for `battery@1` (retained, `SafetyClass::Standard`, **read-only**).
///
/// Projected from the HAP `BatteryService` (`96`): `BatteryLevel` (`68`) -> `level`,
/// `ChargingState` (`8F`) -> `charging`, `StatusLowBattery` (`79`) -> `low`. No
/// characteristic of `BatteryService` is writable, so this schema is emitted but never
/// accepted as a Request.
pub fn battery_schema() -> Schema {
    Schema::new(
        battery(),
        json!({
            "type": "object",
            "properties": {
                "level": { "type": "integer", "minimum": 0, "maximum": 100 },
                "charging": { "type": "boolean" },
                "low": { "type": "boolean" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized battery level, charging and low-battery state")
}

/// Descriptor for `blind@1` (retained, `SafetyClass::Standard`).
///
/// Projected from the HAP `WindowCovering` service (`8C`): `CurrentPosition` (`6D`)
/// -> `position`, `TargetPosition` (`7C`) -> `target_position`, `PositionState` (`72`)
/// -> `state`. A window covering is **not** a physical security barrier, so it is kept
/// out of the [`SafetyClass::Critical`] `cover@1` schema used for garage doors.
pub fn blind_schema() -> Schema {
    Schema::new(
        blind(),
        json!({
            "type": "object",
            "properties": {
                "position": { "type": "integer", "minimum": 0, "maximum": 100 },
                "target_position": { "type": "integer", "minimum": 0, "maximum": 100 },
                "state": { "type": "string" }
            }
        }),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized window covering position and travel state")
}

/// Schemas this projector can accept as Totem Requests (writable HAP characteristics).
///
/// `battery@1` and `occupancy@1` are deliberately absent: every characteristic of the
/// HAP `BatteryService` and `OccupancySensor` services is read-only.
pub fn writable_schemas() -> Vec<SchemaName> {
    vec![
        schemas::switch(),
        schemas::brightness(),
        color(),
        schemas::color_temp(),
        lock(),
        schemas::cover(),
        schemas::thermostat(),
        fan(),
        outlet(),
        blind(),
    ]
}

/// Schemas this projector can emit as Totem Facts.
pub fn emitted_schemas() -> Vec<SchemaName> {
    vec![
        schemas::switch(),
        schemas::brightness(),
        color(),
        schemas::color_temp(),
        schemas::temperature(),
        schemas::humidity(),
        motion(),
        schemas::occupancy(),
        contact(),
        lock(),
        schemas::cover(),
        schemas::thermostat(),
        fan(),
        outlet(),
        battery(),
        blind(),
    ]
}

/// Normalizes a HAP UUID string to short canonical uppercase hex without leading zeros.
///
/// Delegates to [`hap_uuid::normalize_uuid`] so the Controller and the Bridge share a
/// single HAP UUID parser. Accepts `"43"`, `"f"`, `"00000043-0000-1000-8000-0026BB765291"`
/// and the dash-less full form, and rejects anything else (including over-long,
/// non-hex, all-zero or non-Apple-suffix identifiers).
pub fn normalize_hap_uuid(raw: &str) -> Option<String> {
    hap_uuid::normalize_uuid(raw)
}

/// One normalized Totem Thing projected from a HAP accessory.
#[derive(Debug, Clone)]
pub struct ProjectedThing {
    /// Totem path: `<owned_prefix>/<slug>` for a single-service accessory or
    /// `<owned_prefix>/<slug>-svc<service_iid>` when the accessory exposes more
    /// than one functional service.
    pub path: Path,
    /// HAP accessory identifier this Thing was projected from.
    pub accessory_id: u64,
    /// HAP service instance (`iid`) this Thing projects.
    pub service_iid: u64,
    /// Accessory display name (Accessory Information `Name`), for diagnostics only.
    pub name: String,
    /// Schemas this Thing emits state under.
    pub schemas_emitted: Vec<SchemaName>,
    /// Schemas this Thing accepts Requests for.
    pub schemas_accepted: Vec<SchemaName>,
}

/// A single Totem Fact update derived from HAP values.
#[derive(Debug, Clone)]
pub struct FactUpdate {
    /// Target Thing path.
    pub path: Path,
    /// Schema of the Fact payload.
    pub schema: SchemaName,
    /// Normalized payload.
    pub payload: Value,
}

/// Role a HAP characteristic plays inside a projected Totem schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FieldRole {
    /// HAP `On` (`25`) -> `switch@1` `on`.
    SwitchOn,
    /// HAP `Brightness` (`8`) -> `brightness@1` `level`.
    Brightness,
    /// HAP `Hue` (`13`) -> `color@1` `hue`.
    Hue,
    /// HAP `Saturation` (`2F`) -> `color@1` `saturation`.
    Saturation,
    /// HAP `ColorTemperature` (`CE`) -> `color_temp@1` `mireds` / `kelvin`.
    ColorTemperature,
    /// HAP `CurrentTemperature` (`11`) -> `temperature@1` `celsius`.
    Celsius,
    /// HAP `CurrentRelativeHumidity` (`10`) -> `humidity@1` `percent`.
    Percent,
    /// HAP `MotionDetected` (`22`) -> `motion@1` `detected`.
    Motion,
    /// HAP `OccupancyDetected` (`71`) -> `occupancy@1` `occupied`.
    Occupancy,
    /// HAP `ContactSensorState` (`6A`) -> `contact@1` `contact` / `open`.
    ContactState,
    /// HAP `LockCurrentState` (`1D`) -> `lock@1` `locked` / `state`.
    LockCurrent,
    /// HAP `LockTargetState` (`1E`) -> `lock@1` target (diagnostics only).
    LockTarget,
    /// HAP `CurrentDoorState` (`E`) -> `cover@1` `state` / `position`.
    CoverDoorState,
    /// HAP `TargetDoorState` (`32`) -> `cover@1` `target_state`.
    CoverDoorTarget,
    /// HAP `ObstructionDetected` (`24`) -> `cover@1` `obstructed`.
    CoverObstruction,
    /// HAP `CurrentPosition` (`6D`) -> `blind@1` `position`.
    BlindCurrent,
    /// HAP `TargetPosition` (`7C`) -> `blind@1` `target_position`.
    BlindTarget,
    /// HAP `PositionState` (`72`) -> `blind@1` `state`.
    BlindState,
    /// HAP `Active` (`B0`) -> `fan@1` `on`.
    FanActive,
    /// HAP `RotationSpeed` (`29`) -> `fan@1` `speed`.
    FanSpeed,
    /// HAP `On` (`25`) on an `Outlet` service -> `outlet@1` `on`.
    OutletOn,
    /// HAP `OutletInUse` (`26`) -> `outlet@1` `in_use`.
    OutletInUse,
    /// HAP `BatteryLevel` (`68`) -> `battery@1` `level`.
    BatteryLevel,
    /// HAP `ChargingState` (`8F`) -> `battery@1` `charging`.
    BatteryCharging,
    /// HAP `StatusLowBattery` (`79`) -> `battery@1` `low`.
    BatteryLow,
    /// HAP `CurrentHeatingCoolingState` (`F`) -> `thermostat@1` `mode`.
    ThermoCurrentMode,
    /// HAP `TargetHeatingCoolingState` (`33`) -> `thermostat@1` target mode.
    ThermoTargetMode,
    /// HAP `TargetTemperature` (`35`) -> `thermostat@1` `target_celsius`.
    ThermoTargetTemp,
}

/// Encoder turning a normalized Totem payload into a HAP characteristic value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteEncoder {
    /// `switch@1` `{ on }` -> HAP `On` boolean.
    SwitchOn,
    /// `brightness@1` `{ level }` (0.0..=1.0) -> HAP `Brightness` integer 0..=100.
    Brightness,
    /// `color@1` `{ hue }` -> HAP `Hue` float arcdegrees 0..=360.
    ColorHue,
    /// `color@1` `{ saturation }` -> HAP `Saturation` float percentage 0..=100.
    ColorSaturation,
    /// `color_temp@1` `{ mireds }` or `{ kelvin }` -> HAP `ColorTemperature` mireds.
    ColorTemperature,
    /// `lock@1` `{ locked }` -> HAP `TargetLockState` (1 locked / 0 unlocked).
    LockTarget,
    /// `cover@1` `{ target_state }` / `{ position }` -> HAP `TargetDoorState`
    /// (0 open / 1 closed).
    CoverDoorTarget,
    /// `blind@1` `{ position }` (0..=100) -> HAP `TargetPosition` 0..=100.
    BlindPosition,
    /// `fan@1` `{ on }` -> HAP `Active` (1 active / 0 inactive).
    FanActive,
    /// `fan@1` `{ speed }` (0..=100) -> HAP `RotationSpeed` percentage.
    FanSpeed,
    /// `outlet@1` `{ on }` -> HAP `On` boolean.
    OutletOn,
    /// `thermostat@1` `{ mode }` -> HAP `TargetHeatingCoolingState`.
    ThermoMode,
    /// `thermostat@1` `{ target_celsius }` -> HAP `TargetTemperature`.
    ThermoTargetTemp,
}

impl WriteEncoder {
    /// Converts a Totem payload into the HAP characteristic value, or `None` when invalid.
    pub fn encode(self, payload: &Value) -> Option<Value> {
        match self {
            Self::SwitchOn => {
                let on = payload.get("on").and_then(Value::as_bool)?;
                Some(Value::Bool(on))
            }
            Self::OutletOn => {
                let on = payload.get("on").and_then(Value::as_bool)?;
                Some(Value::Bool(on))
            }
            Self::Brightness => {
                let level = payload.get("level").and_then(as_number)?;
                let clamped = level.clamp(0.0, 1.0);
                Some(json!((clamped * 100.0).round() as u64))
            }
            Self::ColorHue => {
                let hue = payload.get("hue").and_then(as_number)?;
                Some(json!(hue.clamp(0.0, 360.0)))
            }
            Self::ColorSaturation => {
                let saturation = payload.get("saturation").and_then(as_number)?;
                Some(json!(saturation.clamp(0.0, 100.0)))
            }
            Self::ColorTemperature => Some(json!(color_temperature_mireds(payload)?)),
            Self::LockTarget => {
                let locked = lock_target_state(payload)?;
                Some(json!(u64::from(locked)))
            }
            Self::CoverDoorTarget => {
                // HAP TargetDoorState: 0 = open, 1 = closed.
                Some(json!(u64::from(cover_target_closed(payload)?)))
            }
            Self::BlindPosition => {
                let position = payload.get("position").and_then(as_number)?;
                Some(json!(position.clamp(0.0, 100.0).round() as u64))
            }
            Self::FanActive => {
                let on = payload.get("on").and_then(Value::as_bool)?;
                Some(json!(u64::from(on)))
            }
            Self::FanSpeed => {
                let speed = payload.get("speed").and_then(as_number)?;
                Some(json!(speed.clamp(0.0, 100.0)))
            }
            Self::ThermoMode => {
                let mode = payload.get("mode").and_then(Value::as_str)?;
                Some(json!(hvac_mode_code(mode)?))
            }
            Self::ThermoTargetTemp => {
                let target = payload.get("target_celsius").and_then(as_number)?;
                Some(json!(target.clamp(10.0, 38.0)))
            }
        }
    }

    /// Returns the normalized Totem payload actually applied for `payload`.
    pub fn normalize(self, payload: &Value) -> Option<Value> {
        match self {
            Self::SwitchOn => {
                let on = payload.get("on").and_then(Value::as_bool)?;
                Some(json!({ "on": on }))
            }
            Self::OutletOn => {
                let on = payload.get("on").and_then(Value::as_bool)?;
                Some(json!({ "on": on }))
            }
            Self::Brightness => {
                let level = payload.get("level").and_then(as_number)?.clamp(0.0, 1.0);
                Some(json!({ "level": level }))
            }
            Self::ColorHue => {
                let hue = payload.get("hue").and_then(as_number)?.clamp(0.0, 360.0);
                Some(json!({ "hue": hue }))
            }
            Self::ColorSaturation => {
                let saturation = payload
                    .get("saturation")
                    .and_then(as_number)?
                    .clamp(0.0, 100.0);
                Some(json!({ "saturation": saturation }))
            }
            Self::ColorTemperature => {
                let mireds = color_temperature_mireds(payload)?;
                Some(json!({ "mireds": mireds, "kelvin": mireds_to_kelvin(mireds) }))
            }
            Self::LockTarget => {
                let locked = lock_target_state(payload)?;
                Some(json!({ "locked": locked, "state": u64::from(locked) }))
            }
            Self::CoverDoorTarget => {
                let closed = cover_target_closed(payload)?;
                Some(json!({
                    "target_state": if closed { "closed" } else { "open" },
                }))
            }
            Self::BlindPosition => {
                let position = payload
                    .get("position")
                    .and_then(as_number)?
                    .clamp(0.0, 100.0)
                    .round() as u64;
                Some(json!({ "position": position }))
            }
            Self::FanActive => {
                let on = payload.get("on").and_then(Value::as_bool)?;
                Some(json!({ "on": on }))
            }
            Self::FanSpeed => {
                let speed = payload.get("speed").and_then(as_number)?.clamp(0.0, 100.0);
                Some(json!({ "speed": speed }))
            }
            Self::ThermoMode => {
                let mode = payload.get("mode").and_then(Value::as_str)?;
                Some(json!({ "mode": mode }))
            }
            Self::ThermoTargetTemp => {
                let target = payload.get("target_celsius").and_then(as_number)?;
                Some(json!({ "target_celsius": target.clamp(10.0, 38.0) }))
            }
        }
    }
}

/// A single HAP characteristic write belonging to a projected schema.
#[derive(Debug, Clone)]
pub struct WriteOp {
    pub aid: u64,
    pub iid: u64,
    /// HAP service instance (`iid`) this write belongs to. Every [`WriteOp`] under
    /// one `(Thing path, schema)` key carries the same `service_iid`.
    pub service_iid: u64,
    pub encoder: WriteEncoder,
}

/// One planned `PUT /characteristics` body for a single `(Thing path, schema)`.
#[derive(Debug, Clone)]
pub struct WritePlan {
    /// Ready-to-send HAP `PUT /characteristics` body.
    pub body: Value,
    /// Normalized Totem payload actually applied by this write.
    pub normalized: Value,
    /// `true` when every characteristic planned for this `(path, schema)` was
    /// encoded; `false` when at least one optional field was absent from the
    /// Request payload and its characteristic was therefore skipped.
    pub complete: bool,
}

#[derive(Debug)]
struct ThingBinding {
    thing: usize,
    schema: SchemaName,
    fields: FieldMap,
}

struct CharRef {
    iid: u64,
    value: Value,
    ev: bool,
}

/// `FieldRole -> (aid, iid)` map for one projected Totem schema.
type FieldMap = BTreeMap<FieldRole, (u64, u64)>;

/// `Schema -> (aid, iid)` fields planned for one HAP service.
type FieldGroups = BTreeMap<SchemaName, BTreeMap<FieldRole, CharRef>>;

/// Complete projection of one accessory database into Totem Things.
#[derive(Debug)]
pub struct Projection {
    things: Vec<ProjectedThing>,
    bindings: Vec<ThingBinding>,
    by_characteristic: BTreeMap<(u64, u64), Vec<usize>>,
    roles: BTreeMap<(u64, u64), FieldRole>,
    writes: BTreeMap<(String, SchemaName), Vec<WriteOp>>,
    subscribe_ids: Vec<(u64, u64)>,
    values: parking_lot::Mutex<BTreeMap<(u64, u64), Value>>,
}

impl Projection {
    /// Parses HAP `GET /accessories` JSON into a bounded Totem projection.
    pub fn parse(accessories: &Value, owned_prefix: &Path) -> Result<Self, ProjectionError> {
        let list = accessories
            .get("accessories")
            .and_then(Value::as_array)
            .ok_or_else(|| ProjectionError::Invalid("missing 'accessories' array".to_string()))?;
        if list.len() > MAX_ACCESSORIES {
            return Err(ProjectionError::TooManyAccessories);
        }

        let mut builder = ProjectionBuilder::new(owned_prefix.as_str());
        for accessory in list {
            builder.add_accessory(accessory)?;
        }
        Ok(builder.finish())
    }

    /// All projected Things in deterministic accessory order.
    pub fn things(&self) -> &[ProjectedThing] {
        &self.things
    }

    /// `(aid, iid)` pairs that support `ev` push notifications.
    pub fn subscription_ids(&self) -> &[(u64, u64)] {
        &self.subscribe_ids
    }

    /// Composes initial Facts from the values advertised in `GET /accessories`.
    pub fn initial_updates(&self) -> Vec<FactUpdate> {
        let values = self.values.lock();
        self.bindings
            .iter()
            .filter_map(|binding| self.compose(binding, &values))
            .collect()
    }

    /// Applies one `EVENT/1.0` JSON payload, returning normalized Totem Facts.
    pub fn event_updates(&self, event: &Value) -> Vec<FactUpdate> {
        let Some(changes) = event.get("characteristics").and_then(Value::as_array) else {
            return Vec::new();
        };

        let mut affected: BTreeSet<usize> = BTreeSet::new();
        {
            let mut values = self.values.lock();
            for change in changes.iter().take(MAX_UPDATES_PER_EVENT) {
                let (Some(aid), Some(iid)) = (
                    change.get("aid").and_then(Value::as_u64),
                    change.get("iid").and_then(Value::as_u64),
                ) else {
                    continue;
                };
                let Some(raw) = change.get("value") else {
                    continue;
                };
                let Some(role) = self.roles.get(&(aid, iid)).copied() else {
                    continue;
                };
                let Some(normalized) = normalize_value(role, raw) else {
                    continue;
                };
                values.insert((aid, iid), normalized);
                if let Some(indices) = self.by_characteristic.get(&(aid, iid)) {
                    affected.extend(indices.iter().copied());
                }
            }

            let mut updates = Vec::with_capacity(affected.len());
            for index in affected {
                if let Some(binding) = self.bindings.get(index) {
                    if let Some(update) = self.compose(binding, &values) {
                        updates.push(update);
                    }
                }
            }
            updates
        }
    }

    /// Builds the HAP `PUT /characteristics` body for a Totem Request payload,
    /// returning `(body, normalized_payload)`.
    ///
    /// Encoders whose optional field is absent from `payload` are skipped (for
    /// example a `thermostat@1` write that only carries `mode` or only
    /// `target_celsius`); a payload no encoder can satisfy returns `None`. Every
    /// write op under one `(path, schema)` belongs to a single HAP service, so the
    /// produced body can never address two doors, locks or switches at once.
    ///
    /// Use [`Projection::write_plan`] when the caller also needs to know whether the
    /// write was *complete* (no characteristic skipped), which decides whether the
    /// applied payload may safely be echoed as a retained Fact.
    pub fn write_body(
        &self,
        path: &Path,
        schema: &SchemaName,
        payload: &Value,
    ) -> Option<(Value, Value)> {
        self.write_plan(path, schema, payload)
            .map(|plan| (plan.body, plan.normalized))
    }

    /// Plans the HAP `PUT /characteristics` body for a Totem Request payload.
    ///
    /// Returns `None` when no characteristic of this `(path, schema)` can be encoded
    /// from `payload`. `complete` is `false` when at least one planned characteristic
    /// was skipped because its optional field was absent, so a partially applied
    /// payload must never replace the retained Fact with a partial one.
    pub fn write_plan(
        &self,
        path: &Path,
        schema: &SchemaName,
        payload: &Value,
    ) -> Option<WritePlan> {
        let ops = self
            .writes
            .get(&(path.as_str().to_string(), schema.clone()))?;
        if ops.is_empty() {
            return None;
        }

        let mut characteristics = Vec::with_capacity(ops.len());
        let mut normalized = Map::new();
        let mut complete = true;
        for op in ops {
            let Some(value) = op.encoder.encode(payload) else {
                complete = false;
                continue;
            };
            if let Some(Value::Object(part)) = op.encoder.normalize(payload) {
                for (key, item) in part {
                    normalized.insert(key, item);
                }
            }
            characteristics.push(json!({ "aid": op.aid, "iid": op.iid, "value": value }));
        }
        if characteristics.is_empty() {
            return None;
        }
        Some(WritePlan {
            body: json!({ "characteristics": characteristics }),
            normalized: Value::Object(normalized),
            complete,
        })
    }

    fn compose(
        &self,
        binding: &ThingBinding,
        values: &BTreeMap<(u64, u64), Value>,
    ) -> Option<FactUpdate> {
        let thing = self.things.get(binding.thing)?;
        let get = |role: FieldRole| -> Option<&Value> {
            binding.fields.get(&role).and_then(|key| values.get(key))
        };

        let payload = match binding.schema.family() {
            "switch" => json!({ "on": get(FieldRole::SwitchOn)?.as_bool()? }),
            "brightness" => {
                let hap = as_number(get(FieldRole::Brightness)?)?;
                json!({ "level": (hap / 100.0).clamp(0.0, 1.0) })
            }
            "color" => {
                let mut object = Map::new();
                if let Some(hue) = get(FieldRole::Hue).and_then(as_number) {
                    object.insert("hue".to_string(), json!(hue.clamp(0.0, 360.0)));
                }
                if let Some(saturation) = get(FieldRole::Saturation).and_then(as_number) {
                    object.insert(
                        "saturation".to_string(),
                        json!(saturation.clamp(0.0, 100.0)),
                    );
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "color_temp" => {
                // HAP `ColorTemperature` is uint16 mireds (140..=500); Totem
                // `color_temp@1` carries both mireds and the derived Kelvin value.
                let mireds = get(FieldRole::ColorTemperature)?
                    .as_u64()?
                    .clamp(MIN_COLOR_TEMPERATURE_MIREDS, MAX_COLOR_TEMPERATURE_MIREDS);
                json!({ "mireds": mireds, "kelvin": mireds_to_kelvin(mireds) })
            }
            "temperature" => json!({ "celsius": as_number(get(FieldRole::Celsius)?)? }),
            "humidity" => {
                let percent = as_number(get(FieldRole::Percent)?)?.clamp(0.0, 100.0);
                json!({ "percent": percent })
            }
            "motion" => json!({ "detected": get(FieldRole::Motion)?.as_bool()? }),
            "occupancy" => {
                // HAP `OccupancyDetected`: 0 = not occupied, 1 = occupied.
                let occupied = get(FieldRole::Occupancy)?.as_u64()? != 0;
                json!({ "occupied": occupied })
            }
            "contact" => {
                // HAP: 0 = contact detected (closed), 1 = contact not detected (open).
                let state = get(FieldRole::ContactState)?.as_u64()?;
                let open = state == 1;
                json!({ "contact": !open, "open": open })
            }
            "lock" => {
                let state = get(FieldRole::LockCurrent)?.as_u64()?;
                json!({ "locked": state == 1, "state": state })
            }
            "cover" => {
                // Garage doors expose `CurrentDoorState` only. Every HAP value 0..=4
                // maps to a distinct Totem state so a transitional push never leaves a
                // stale "closed" Fact behind.
                let door = get(FieldRole::CoverDoorState)?.as_u64()?;
                let label = door_state_label(door)?;
                let position = match door {
                    0 => 1.0,
                    1 => 0.0,
                    // Opening/closing/stopped: the true travel position is unknown, so
                    // report mid-position like other Totem adapters.
                    _ => 0.5,
                };
                let mut object = Map::new();
                object.insert("position".to_string(), json!(position));
                object.insert("state".to_string(), json!(label));
                if let Some(obstructed) = get(FieldRole::CoverObstruction).and_then(Value::as_bool)
                {
                    object.insert("obstructed".to_string(), json!(obstructed));
                }
                if let Some(target) = get(FieldRole::CoverDoorTarget).and_then(Value::as_u64) {
                    if let Some(label) = door_target_label(target) {
                        object.insert("target_state".to_string(), json!(label));
                    }
                }
                Value::Object(object)
            }
            "blind" => {
                // HAP `CurrentPosition` / `TargetPosition` are uint8 percentages.
                let position = get(FieldRole::BlindCurrent)?.as_u64()?.min(100);
                let mut object = Map::new();
                object.insert("position".to_string(), json!(position));
                if let Some(target) = get(FieldRole::BlindTarget).and_then(Value::as_u64) {
                    object.insert("target_position".to_string(), json!(target.min(100)));
                }
                object.insert(
                    "state".to_string(),
                    json!(blind_state_label(
                        get(FieldRole::BlindState).and_then(Value::as_u64)
                    )),
                );
                Value::Object(object)
            }
            "fan" => {
                let mut object = Map::new();
                if let Some(active) = get(FieldRole::FanActive).and_then(Value::as_u64) {
                    // HAP `Active`: 0 = inactive, 1 = active.
                    object.insert("on".to_string(), json!(active != 0));
                }
                if let Some(speed) = get(FieldRole::FanSpeed).and_then(as_number) {
                    object.insert("speed".to_string(), json!(speed.clamp(0.0, 100.0)));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "outlet" => {
                let mut object = Map::new();
                if let Some(on) = get(FieldRole::OutletOn).and_then(Value::as_bool) {
                    object.insert("on".to_string(), json!(on));
                }
                if let Some(in_use) = get(FieldRole::OutletInUse).and_then(Value::as_bool) {
                    object.insert("in_use".to_string(), json!(in_use));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "battery" => {
                let mut object = Map::new();
                if let Some(level) = get(FieldRole::BatteryLevel).and_then(Value::as_u64) {
                    object.insert("level".to_string(), json!(level.min(100)));
                }
                if let Some(state) = get(FieldRole::BatteryCharging).and_then(Value::as_u64) {
                    // HAP `ChargingState`: 0 not charging, 1 charging, 2 not chargeable.
                    object.insert("charging".to_string(), json!(state == 1));
                }
                if let Some(low) = get(FieldRole::BatteryLow).and_then(Value::as_u64) {
                    // HAP `StatusLowBattery`: 0 normal, 1 low.
                    object.insert("low".to_string(), json!(low == 1));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            "thermostat" => {
                let mut object = Map::new();
                if let Some(mode) = get(FieldRole::ThermoCurrentMode).and_then(Value::as_u64) {
                    object.insert("mode".to_string(), json!(hvac_mode_label(mode)));
                }
                if let Some(target) = get(FieldRole::ThermoTargetTemp).and_then(as_number) {
                    object.insert("target_celsius".to_string(), json!(target));
                }
                if let Some(current) = get(FieldRole::Celsius).and_then(as_number) {
                    object.insert("current_celsius".to_string(), json!(current));
                }
                if object.is_empty() {
                    return None;
                }
                Value::Object(object)
            }
            _ => return None,
        };

        Some(FactUpdate {
            path: thing.path.clone(),
            schema: binding.schema.clone(),
            payload,
        })
    }
}

struct ProjectionBuilder<'a> {
    prefix: &'a str,
    things: Vec<ProjectedThing>,
    bindings: Vec<ThingBinding>,
    by_characteristic: BTreeMap<(u64, u64), Vec<usize>>,
    roles: BTreeMap<(u64, u64), FieldRole>,
    writes: BTreeMap<(String, SchemaName), Vec<WriteOp>>,
    subscribe_ids: Vec<(u64, u64)>,
    values: BTreeMap<(u64, u64), Value>,
    used_slugs: BTreeSet<String>,
}

impl<'a> ProjectionBuilder<'a> {
    fn new(prefix: &'a str) -> Self {
        Self {
            prefix,
            things: Vec::new(),
            bindings: Vec::new(),
            by_characteristic: BTreeMap::new(),
            roles: BTreeMap::new(),
            writes: BTreeMap::new(),
            subscribe_ids: Vec::new(),
            values: BTreeMap::new(),
            used_slugs: BTreeSet::new(),
        }
    }

    fn finish(self) -> Projection {
        Projection {
            things: self.things,
            bindings: self.bindings,
            by_characteristic: self.by_characteristic,
            roles: self.roles,
            writes: self.writes,
            subscribe_ids: dedup_pairs(self.subscribe_ids),
            values: parking_lot::Mutex::new(self.values),
        }
    }

    fn add_accessory(&mut self, accessory: &Value) -> Result<(), ProjectionError> {
        let aid = accessory
            .get("aid")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                ProjectionError::Invalid("accessory missing numeric 'aid'".to_string())
            })?;
        let services = accessory
            .get("services")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                ProjectionError::Invalid(format!("accessory {aid} missing 'services'"))
            })?;
        if services.len() > MAX_SERVICES_PER_ACCESSORY {
            return Err(ProjectionError::TooManyServices { aid });
        }

        let mut parsed = Vec::with_capacity(services.len());
        // HAP instance identifiers (`iid`) are unique within one accessory. A repeated
        // `iid` is malformed, and accepting it would let two different characteristics
        // share one `(aid, iid)` key — cross-contaminating the role/value tables. The
        // first occurrence wins and later duplicates are ignored.
        let mut seen_iids: BTreeSet<u64> = BTreeSet::new();
        for service in services {
            let service_type = service
                .get("type")
                .and_then(Value::as_str)
                .and_then(normalize_hap_uuid)
                .unwrap_or_default();
            let service_iid = service.get("iid").and_then(Value::as_u64).unwrap_or(0);
            let raw_chars = service
                .get("characteristics")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    ProjectionError::Invalid(format!(
                        "accessory {aid} service missing characteristics"
                    ))
                })?;
            if raw_chars.len() > MAX_CHARACTERISTICS_PER_SERVICE {
                return Err(ProjectionError::TooManyCharacteristics {
                    aid,
                    iid: service_iid,
                });
            }
            if !seen_iids.insert(service_iid) {
                continue;
            }

            let mut chars: BTreeMap<String, CharRef> = BTreeMap::new();
            for characteristic in raw_chars {
                let (Some(iid), Some(kind)) = (
                    characteristic.get("iid").and_then(Value::as_u64),
                    characteristic
                        .get("type")
                        .and_then(Value::as_str)
                        .and_then(normalize_hap_uuid),
                ) else {
                    continue;
                };
                if !seen_iids.insert(iid) {
                    continue;
                };
                let ev = characteristic
                    .get("perms")
                    .and_then(Value::as_array)
                    .is_some_and(|perms| perms.iter().any(|p| p.as_str() == Some("ev")));
                chars.insert(
                    kind,
                    CharRef {
                        iid,
                        value: characteristic.get("value").cloned().unwrap_or(Value::Null),
                        ev,
                    },
                );
            }
            parsed.push((service_iid, service_type, chars));
        }

        let name = parsed
            .iter()
            .find(|(_, service_type, _)| service_type == hap_uuid::ACCESSORY_INFORMATION)
            .and_then(|(_, _, chars)| chars.get(hap_uuid::NAME))
            .and_then(|reference| reference.value.as_str())
            .map(str::to_string);

        // Plan each functional service independently. `groups` and `write_ops`
        // for one service only ever reference that service's own characteristics.
        let mut service_plans: Vec<ServicePlan> = Vec::with_capacity(parsed.len());
        for (service_iid, service_type, chars) in &parsed {
            let (groups, write_ops) = plan_service(aid, *service_iid, service_type, chars);
            if groups.is_empty() {
                continue;
            }
            service_plans.push(ServicePlan {
                service_iid: *service_iid,
                groups,
                write_ops,
            });
        }
        if service_plans.is_empty() {
            return Ok(());
        }

        let planned_bindings: usize = service_plans.iter().map(|plan| plan.groups.len()).sum();
        if self.bindings.len() + planned_bindings > MAX_BINDINGS {
            return Err(ProjectionError::TooManyBindings);
        }

        // A multi-service accessory (two garage doors, two locks, a light plus a
        // switch, ...) must never collapse into a single Thing: one Totem Request
        // — and one Critical `Ask` approval — would then actuate every service.
        let multi_service = service_plans.len() > 1;
        let base = self.base_slug(name.as_deref(), aid);

        for plan in service_plans {
            let slug = if multi_service {
                self.reserve_slug(&format!("{base}-svc{}", plan.service_iid), aid)
            } else {
                self.reserve_slug(&base, aid)
            };
            let path = self.thing_path(&slug)?;
            let thing_index = self.things.len();

            let mut emitted = Vec::with_capacity(plan.groups.len());
            for (schema, fields) in plan.groups {
                let mut field_map = BTreeMap::new();
                for (role, reference) in fields {
                    let key = (aid, reference.iid);
                    field_map.insert(role, key);
                    self.roles.entry(key).or_insert(role);
                    if let Some(normalized) = normalize_value(role, &reference.value) {
                        self.values.insert(key, normalized);
                    }
                    if reference.ev {
                        self.subscribe_ids.push(key);
                    }
                }
                if field_map.is_empty() {
                    continue;
                }
                let binding_index = self.bindings.len();
                for key in field_map.values() {
                    self.by_characteristic
                        .entry(*key)
                        .or_default()
                        .push(binding_index);
                }
                emitted.push(schema.clone());
                self.bindings.push(ThingBinding {
                    thing: thing_index,
                    schema,
                    fields: field_map,
                });
            }
            if emitted.is_empty() {
                continue;
            }
            if self.roles.len() > MAX_BINDINGS {
                return Err(ProjectionError::TooManyBindings);
            }

            let mut accepted = Vec::new();
            for (schema, ops) in plan.write_ops {
                if ops.is_empty() {
                    continue;
                }
                accepted.push(schema.clone());
                self.writes.insert((path.as_str().to_string(), schema), ops);
            }

            self.things.push(ProjectedThing {
                path,
                accessory_id: aid,
                service_iid: plan.service_iid,
                name: name.clone().unwrap_or_else(|| format!("accessory-{aid}")),
                schemas_emitted: emitted,
                schemas_accepted: accepted,
            });
        }
        Ok(())
    }

    fn thing_path(&self, slug: &str) -> Result<Path, ProjectionError> {
        let raw = if self.prefix == "/" {
            format!("/{slug}")
        } else {
            format!("{}/{slug}", self.prefix.trim_end_matches('/'))
        };
        Ok(Path::new(raw)?)
    }

    /// Base slug for an accessory name, falling back to the AID.
    fn base_slug(&self, name: Option<&str>, aid: u64) -> String {
        name.map(slugify)
            .filter(|slug| !slug.is_empty())
            .unwrap_or_else(|| format!("accessory-{aid}"))
    }

    /// Reserves `base`, falling back to deterministic `-<aid>` suffixed variants.
    fn reserve_slug(&mut self, base: &str, aid: u64) -> String {
        if self.used_slugs.insert(base.to_string()) {
            return base.to_string();
        }
        for suffix in 0..MAX_ACCESSORIES {
            let candidate = if suffix == 0 {
                format!("{base}-{aid}")
            } else {
                format!("{base}-{aid}-{suffix}")
            };
            if self.used_slugs.insert(candidate.clone()) {
                return candidate;
            }
        }
        format!("{base}-{aid}-{MAX_ACCESSORIES}")
    }
}

/// Planning state for exactly one HAP service, which becomes one Totem Thing.
struct ServicePlan {
    service_iid: u64,
    groups: FieldGroups,
    write_ops: BTreeMap<SchemaName, Vec<WriteOp>>,
}

/// Plans the Totem schemas of exactly one HAP service.
///
/// Every returned field and write op references a characteristic of `chars`, so a
/// projected `(path, schema)` write can never straddle two HAP services.
fn plan_service(
    aid: u64,
    service_iid: u64,
    service_type: &str,
    chars: &BTreeMap<String, CharRef>,
) -> (FieldGroups, BTreeMap<SchemaName, Vec<WriteOp>>) {
    let mut groups: FieldGroups = BTreeMap::new();
    let mut write_ops: BTreeMap<SchemaName, Vec<WriteOp>> = BTreeMap::new();

    match service_type {
        hap_uuid::LIGHTBULB => {
            add_field(
                &mut groups,
                schemas::switch(),
                FieldRole::SwitchOn,
                chars.get(hap_uuid::ON),
            );
            add_field(
                &mut groups,
                schemas::brightness(),
                FieldRole::Brightness,
                chars.get(hap_uuid::BRIGHTNESS),
            );
            // A colour lightbulb adds `Hue` / `Saturation` and/or `ColorTemperature`
            // to the very same HAP service, so all four Totem schemas share it.
            add_field(
                &mut groups,
                color(),
                FieldRole::Hue,
                chars.get(hap_uuid::HUE),
            );
            add_field(
                &mut groups,
                color(),
                FieldRole::Saturation,
                chars.get(hap_uuid::SATURATION),
            );
            add_field(
                &mut groups,
                schemas::color_temp(),
                FieldRole::ColorTemperature,
                chars.get(hap_uuid::COLOR_TEMPERATURE),
            );
            add_write(
                &mut write_ops,
                schemas::switch(),
                aid,
                service_iid,
                chars.get(hap_uuid::ON),
                WriteEncoder::SwitchOn,
            );
            add_write(
                &mut write_ops,
                schemas::brightness(),
                aid,
                service_iid,
                chars.get(hap_uuid::BRIGHTNESS),
                WriteEncoder::Brightness,
            );
            add_write(
                &mut write_ops,
                color(),
                aid,
                service_iid,
                chars.get(hap_uuid::HUE),
                WriteEncoder::ColorHue,
            );
            add_write(
                &mut write_ops,
                color(),
                aid,
                service_iid,
                chars.get(hap_uuid::SATURATION),
                WriteEncoder::ColorSaturation,
            );
            add_write(
                &mut write_ops,
                schemas::color_temp(),
                aid,
                service_iid,
                chars.get(hap_uuid::COLOR_TEMPERATURE),
                WriteEncoder::ColorTemperature,
            );
        }
        hap_uuid::SWITCH => {
            add_field(
                &mut groups,
                schemas::switch(),
                FieldRole::SwitchOn,
                chars.get(hap_uuid::ON),
            );
            add_write(
                &mut write_ops,
                schemas::switch(),
                aid,
                service_iid,
                chars.get(hap_uuid::ON),
                WriteEncoder::SwitchOn,
            );
        }
        hap_uuid::OUTLET => {
            // HAP `Outlet` (47) carries `On` + `OutletInUse`, so it projects onto
            // `outlet@1` rather than the plain `switch@1` of a `Switch` (49).
            add_field(
                &mut groups,
                outlet(),
                FieldRole::OutletOn,
                chars.get(hap_uuid::ON),
            );
            add_field(
                &mut groups,
                outlet(),
                FieldRole::OutletInUse,
                chars.get(hap_uuid::OUTLET_IN_USE),
            );
            add_write(
                &mut write_ops,
                outlet(),
                aid,
                service_iid,
                chars.get(hap_uuid::ON),
                WriteEncoder::OutletOn,
            );
        }
        hap_uuid::FAN => {
            add_field(
                &mut groups,
                fan(),
                FieldRole::FanActive,
                chars.get(hap_uuid::ACTIVE),
            );
            add_field(
                &mut groups,
                fan(),
                FieldRole::FanSpeed,
                chars.get(hap_uuid::ROTATION_SPEED),
            );
            add_write(
                &mut write_ops,
                fan(),
                aid,
                service_iid,
                chars.get(hap_uuid::ACTIVE),
                WriteEncoder::FanActive,
            );
            add_write(
                &mut write_ops,
                fan(),
                aid,
                service_iid,
                chars.get(hap_uuid::ROTATION_SPEED),
                WriteEncoder::FanSpeed,
            );
        }
        // Every `BatteryService` characteristic is read-only: `battery@1` is emitted
        // and never accepted as a Request.
        hap_uuid::BATTERY_SERVICE => {
            add_field(
                &mut groups,
                battery(),
                FieldRole::BatteryLevel,
                chars.get(hap_uuid::BATTERY_LEVEL),
            );
            add_field(
                &mut groups,
                battery(),
                FieldRole::BatteryCharging,
                chars.get(hap_uuid::CHARGING_STATE),
            );
            add_field(
                &mut groups,
                battery(),
                FieldRole::BatteryLow,
                chars.get(hap_uuid::STATUS_LOW_BATTERY),
            );
        }
        hap_uuid::TEMPERATURE_SENSOR => add_field(
            &mut groups,
            schemas::temperature(),
            FieldRole::Celsius,
            chars.get(hap_uuid::CURRENT_TEMPERATURE),
        ),
        hap_uuid::HUMIDITY_SENSOR => add_field(
            &mut groups,
            schemas::humidity(),
            FieldRole::Percent,
            chars.get(hap_uuid::CURRENT_RELATIVE_HUMIDITY),
        ),
        hap_uuid::MOTION_SENSOR => add_field(
            &mut groups,
            motion(),
            FieldRole::Motion,
            chars.get(hap_uuid::MOTION_DETECTED),
        ),
        // `OccupancySensor` (86) is read-only, exactly like `BatteryService`.
        hap_uuid::OCCUPANCY_SENSOR => add_field(
            &mut groups,
            schemas::occupancy(),
            FieldRole::Occupancy,
            chars.get(hap_uuid::OCCUPANCY_DETECTED),
        ),
        hap_uuid::CONTACT_SENSOR => add_field(
            &mut groups,
            contact(),
            FieldRole::ContactState,
            chars.get(hap_uuid::CONTACT_SENSOR_STATE),
        ),
        hap_uuid::LOCK_MECHANISM => {
            add_field(
                &mut groups,
                lock(),
                FieldRole::LockCurrent,
                chars.get(hap_uuid::LOCK_CURRENT_STATE),
            );
            add_field(
                &mut groups,
                lock(),
                FieldRole::LockTarget,
                chars.get(hap_uuid::LOCK_TARGET_STATE),
            );
            add_write(
                &mut write_ops,
                lock(),
                aid,
                service_iid,
                chars.get(hap_uuid::LOCK_TARGET_STATE),
                WriteEncoder::LockTarget,
            );
        }
        hap_uuid::GARAGE_DOOR_OPENER => {
            add_field(
                &mut groups,
                schemas::cover(),
                FieldRole::CoverDoorState,
                chars.get(hap_uuid::CURRENT_DOOR_STATE),
            );
            add_field(
                &mut groups,
                schemas::cover(),
                FieldRole::CoverDoorTarget,
                chars.get(hap_uuid::TARGET_DOOR_STATE),
            );
            add_field(
                &mut groups,
                schemas::cover(),
                FieldRole::CoverObstruction,
                chars.get(hap_uuid::OBSTRUCTION_DETECTED),
            );
            add_write(
                &mut write_ops,
                schemas::cover(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_DOOR_STATE),
                WriteEncoder::CoverDoorTarget,
            );
        }
        hap_uuid::WINDOW_COVERING => {
            add_field(
                &mut groups,
                blind(),
                FieldRole::BlindCurrent,
                chars.get(hap_uuid::CURRENT_POSITION),
            );
            add_field(
                &mut groups,
                blind(),
                FieldRole::BlindTarget,
                chars.get(hap_uuid::TARGET_POSITION),
            );
            add_field(
                &mut groups,
                blind(),
                FieldRole::BlindState,
                chars.get(hap_uuid::POSITION_STATE),
            );
            add_write(
                &mut write_ops,
                blind(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_POSITION),
                WriteEncoder::BlindPosition,
            );
        }
        hap_uuid::THERMOSTAT => {
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::ThermoCurrentMode,
                chars.get(hap_uuid::CURRENT_HEATING_COOLING_STATE),
            );
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::ThermoTargetMode,
                chars.get(hap_uuid::TARGET_HEATING_COOLING_STATE),
            );
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::Celsius,
                chars.get(hap_uuid::CURRENT_TEMPERATURE),
            );
            add_field(
                &mut groups,
                schemas::thermostat(),
                FieldRole::ThermoTargetTemp,
                chars.get(hap_uuid::TARGET_TEMPERATURE),
            );
            add_write(
                &mut write_ops,
                schemas::thermostat(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_HEATING_COOLING_STATE),
                WriteEncoder::ThermoMode,
            );
            add_write(
                &mut write_ops,
                schemas::thermostat(),
                aid,
                service_iid,
                chars.get(hap_uuid::TARGET_TEMPERATURE),
                WriteEncoder::ThermoTargetTemp,
            );
        }
        // Metadata-only services (`3E` Accessory Information, `A2` Protocol
        // Information) and unknown services never become Things.
        _ => {}
    }

    (groups, write_ops)
}

fn add_field(
    groups: &mut FieldGroups,
    schema: SchemaName,
    role: FieldRole,
    characteristic: Option<&CharRef>,
) {
    let Some(reference) = characteristic else {
        return;
    };
    groups.entry(schema).or_default().insert(
        role,
        CharRef {
            iid: reference.iid,
            value: reference.value.clone(),
            ev: reference.ev,
        },
    );
}

fn add_write(
    writes: &mut BTreeMap<SchemaName, Vec<WriteOp>>,
    schema: SchemaName,
    aid: u64,
    service_iid: u64,
    characteristic: Option<&CharRef>,
    encoder: WriteEncoder,
) {
    let Some(reference) = characteristic else {
        return;
    };
    writes.entry(schema).or_default().push(WriteOp {
        aid,
        iid: reference.iid,
        service_iid,
        encoder,
    });
}

/// Normalizes a raw HAP characteristic value into the representation `role` expects.
fn normalize_value(role: FieldRole, raw: &Value) -> Option<Value> {
    match role {
        FieldRole::SwitchOn
        | FieldRole::Motion
        | FieldRole::OutletOn
        | FieldRole::OutletInUse
        | FieldRole::CoverObstruction => as_bool(raw).map(Value::Bool),
        FieldRole::Brightness
        | FieldRole::Hue
        | FieldRole::Saturation
        | FieldRole::Celsius
        | FieldRole::Percent
        | FieldRole::FanSpeed
        | FieldRole::ThermoTargetTemp => as_number(raw).map(|n| json!(n)),
        FieldRole::ColorTemperature
        | FieldRole::Occupancy
        | FieldRole::ContactState
        | FieldRole::LockCurrent
        | FieldRole::LockTarget
        | FieldRole::CoverDoorState
        | FieldRole::CoverDoorTarget
        | FieldRole::BlindCurrent
        | FieldRole::BlindTarget
        | FieldRole::BlindState
        | FieldRole::FanActive
        | FieldRole::BatteryLevel
        | FieldRole::BatteryCharging
        | FieldRole::BatteryLow
        | FieldRole::ThermoCurrentMode
        | FieldRole::ThermoTargetMode => as_u64(raw).map(|n| json!(n)),
    }
}

fn as_number(value: &Value) -> Option<f64> {
    value.as_f64().or_else(|| value.as_u64().map(|n| n as f64))
}

fn as_u64(value: &Value) -> Option<u64> {
    if let Some(n) = value.as_u64() {
        return Some(n);
    }
    let float = value.as_f64()?;
    if float.is_finite() && (0.0..=u32::MAX as f64).contains(&float) {
        Some(float.round() as u64)
    } else {
        None
    }
}

/// Reads a HAP boolean characteristic.
///
/// HAP declares `On`, `MotionDetected`, `OutletInUse` and `ObstructionDetected` as
/// `bool` (HAP R2 Table 6-5), but accessories are known to encode them as `0`/`1`,
/// so a numeric value is accepted and normalized to a JSON boolean.
fn as_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(flag) => Some(*flag),
        other => as_u64(other).map(|n| n != 0),
    }
}

/// Converts HAP `ColorTemperature` mireds into Kelvin (`K = 1_000_000 / mireds`).
fn mireds_to_kelvin(mireds: u64) -> u64 {
    if mireds == 0 {
        return 0;
    }
    (1_000_000.0 / mireds as f64).round() as u64
}

/// Resolves the HAP `ColorTemperature` value (mireds) for a `color_temp@1` payload.
///
/// An explicit `mireds` wins over `kelvin` because mireds is the HAP-native unit; the
/// result is clamped to the HAP range [`MIN_COLOR_TEMPERATURE_MIREDS`]..=
/// [`MAX_COLOR_TEMPERATURE_MIREDS`] so an out-of-range Request can never be written.
fn color_temperature_mireds(payload: &Value) -> Option<u64> {
    let mireds = match payload.get("mireds").and_then(as_u64) {
        Some(mireds) => mireds,
        None => {
            let kelvin = payload.get("kelvin").and_then(as_number)?;
            if !kelvin.is_finite() || kelvin <= 0.0 {
                return None;
            }
            (1_000_000.0 / kelvin).round() as u64
        }
    };
    Some(mireds.clamp(MIN_COLOR_TEMPERATURE_MIREDS, MAX_COLOR_TEMPERATURE_MIREDS))
}

/// Resolves the HAP `TargetDoorState` (`0` open / `1` closed) from a `cover@1` payload.
///
/// An explicit `target_state` of `"open"` / `"closed"` wins; otherwise the normalized
/// `position` (`0.0` fully closed .. `1.0` fully open) decides. Anything else is
/// rejected rather than guessed, because a wrong guess moves a physical barrier.
fn cover_target_closed(payload: &Value) -> Option<bool> {
    match payload.get("target_state") {
        Some(Value::String(state)) => match state.as_str() {
            "open" => Some(false),
            "closed" => Some(true),
            _ => None,
        },
        Some(_) => None,
        None => {
            let position = payload.get("position").and_then(as_number)?.clamp(0.0, 1.0);
            Some(position < 0.5)
        }
    }
}

/// Resolves the HAP `TargetLockState` from a `lock@1` payload.
///
/// Only an explicit `locked` boolean or an unambiguous `state` of `0`
/// (unsecured) / `1` (secured) is accepted. A jammed (`2`) or unknown (`3`)
/// state is rejected even when `locked` is also present, so a contradictory
/// payload can never fail open to "unlocked".
fn lock_target_state(payload: &Value) -> Option<bool> {
    let state = match payload.get("state") {
        Some(raw) => match as_u64(raw) {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => return None,
        },
        None => None,
    };
    match payload.get("locked").and_then(Value::as_bool) {
        Some(locked) => Some(locked),
        None => state,
    }
}

fn hvac_mode_code(mode: &str) -> Option<u64> {
    match mode {
        "off" => Some(0),
        "heat" => Some(1),
        "cool" => Some(2),
        "auto" => Some(3),
        _ => None,
    }
}

fn hvac_mode_label(code: u64) -> &'static str {
    match code {
        1 => "heat",
        2 => "cool",
        3 => "auto",
        _ => "off",
    }
}

fn door_state_label(code: u64) -> Option<&'static str> {
    match code {
        0 => Some("open"),
        1 => Some("closed"),
        2 => Some("opening"),
        3 => Some("closing"),
        4 => Some("stopped"),
        _ => None,
    }
}

/// Maps HAP `TargetDoorState` (`0` open / `1` closed) to the `cover@1` label.
fn door_target_label(code: u64) -> Option<&'static str> {
    match code {
        0 => Some("open"),
        1 => Some("closed"),
        _ => None,
    }
}

/// Maps HAP `PositionState` to the `blind@1` travel state.
///
/// HAP R2 defines `0` = decreasing, `1` = increasing, `2` = stopped; a missing or
/// unknown value is reported as `"stopped"`, never as motion.
fn blind_state_label(code: Option<u64>) -> &'static str {
    match code {
        Some(0) => "closing",
        Some(1) => "opening",
        _ => "stopped",
    }
}

/// Slugifies an accessory name into a safe Totem path segment.
///
/// Only ASCII lowercase alphanumerics, `_` and `-` survive; whitespace and dots
/// become `-`. Everything else is dropped, so no traversal or control characters
/// can ever reach a Totem [`Path`].
pub fn slugify(name: &str) -> String {
    let mut out = String::with_capacity(name.len().min(MAX_SLUG_CHARS));
    for character in name.chars() {
        if out.len() >= MAX_SLUG_CHARS {
            break;
        }
        if character.is_ascii_alphanumeric() {
            out.push(character.to_ascii_lowercase());
        } else if matches!(character, '_' | '-') {
            out.push(character);
        } else if matches!(character, ' ' | '.' | '/' | ':') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

fn dedup_pairs(pairs: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    let mut unique: BTreeSet<(u64, u64)> = BTreeSet::new();
    for pair in pairs {
        unique.insert(pair);
    }
    unique.into_iter().collect()
}

fn schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name is valid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_core::SafetyClass;

    fn prefix() -> Path {
        Path::new("/homekit").expect("static prefix")
    }

    #[test]
    fn normalizes_short_and_full_apple_uuids() {
        assert_eq!(normalize_hap_uuid("43").as_deref(), Some("43"));
        assert_eq!(normalize_hap_uuid("f").as_deref(), Some("F"));
        assert_eq!(
            normalize_hap_uuid("00000043-0000-1000-8000-0026BB765291").as_deref(),
            Some("43")
        );
        assert_eq!(
            normalize_hap_uuid("0000000F-0000-1000-8000-0026bb765291").as_deref(),
            Some("F")
        );
        assert_eq!(normalize_hap_uuid("6A").as_deref(), Some("6A"));
        assert_eq!(normalize_hap_uuid("not-a-uuid"), None);
        // A full UUID with a non-Apple suffix is not a HAP UUID.
        assert_eq!(
            normalize_hap_uuid("00000043-0000-1000-8000-0026BB765292"),
            None
        );
        assert_eq!(normalize_hap_uuid("0"), None);
        assert_eq!(normalize_hap_uuid(""), None);
    }

    #[test]
    fn hap_type_constants_match_the_contract_table() {
        // The two constants that were wrong in this file, plus every UUID this
        // projector relies on (HAP R2 Chapters 8 and 9).
        assert_eq!(hap_uuid::GARAGE_DOOR_OPENER, "41");
        assert_eq!(hap_uuid::TARGET_POSITION, "7C");
        for (actual, expected) in [
            (hap_uuid::LIGHTBULB, "43"),
            (hap_uuid::SWITCH, "49"),
            (hap_uuid::OUTLET, "47"),
            (hap_uuid::FAN, "B7"),
            (hap_uuid::BATTERY_SERVICE, "96"),
            (hap_uuid::OCCUPANCY_SENSOR, "86"),
            (hap_uuid::MOTION_SENSOR, "85"),
            (hap_uuid::CONTACT_SENSOR, "80"),
            (hap_uuid::LOCK_MECHANISM, "45"),
            (hap_uuid::THERMOSTAT, "4A"),
            (hap_uuid::TEMPERATURE_SENSOR, "8A"),
            (hap_uuid::HUMIDITY_SENSOR, "82"),
            (hap_uuid::WINDOW_COVERING, "8C"),
            (hap_uuid::ON, "25"),
            (hap_uuid::BRIGHTNESS, "8"),
            (hap_uuid::HUE, "13"),
            (hap_uuid::SATURATION, "2F"),
            (hap_uuid::COLOR_TEMPERATURE, "CE"),
            (hap_uuid::CURRENT_TEMPERATURE, "11"),
            (hap_uuid::CURRENT_RELATIVE_HUMIDITY, "10"),
            (hap_uuid::MOTION_DETECTED, "22"),
            (hap_uuid::OCCUPANCY_DETECTED, "71"),
            (hap_uuid::CONTACT_SENSOR_STATE, "6A"),
            (hap_uuid::LOCK_CURRENT_STATE, "1D"),
            (hap_uuid::LOCK_TARGET_STATE, "1E"),
            (hap_uuid::CURRENT_DOOR_STATE, "E"),
            (hap_uuid::TARGET_DOOR_STATE, "32"),
            (hap_uuid::OBSTRUCTION_DETECTED, "24"),
            (hap_uuid::CURRENT_POSITION, "6D"),
            (hap_uuid::POSITION_STATE, "72"),
            (hap_uuid::ACTIVE, "B0"),
            (hap_uuid::ROTATION_SPEED, "29"),
            (hap_uuid::OUTLET_IN_USE, "26"),
            (hap_uuid::BATTERY_LEVEL, "68"),
            (hap_uuid::CHARGING_STATE, "8F"),
            (hap_uuid::STATUS_LOW_BATTERY, "79"),
            (hap_uuid::CURRENT_HEATING_COOLING_STATE, "F"),
            (hap_uuid::TARGET_HEATING_COOLING_STATE, "33"),
            (hap_uuid::TARGET_TEMPERATURE, "35"),
        ] {
            assert_eq!(actual, expected);
        }
        // The legacy Fan service must never be mistaken for a garage door.
        assert_ne!(hap_uuid::GARAGE_DOOR_OPENER, "40");
        assert_ne!(hap_uuid::TARGET_POSITION, "6B");
    }

    #[test]
    fn lock_schema_is_critical_and_cover_reuses_sdk_descriptor() {
        assert_eq!(lock_schema().safety, SafetyClass::Critical);
        assert_eq!(schemas::cover_schema().safety, SafetyClass::Critical);
        assert_eq!(contact_schema().safety, SafetyClass::Standard);
    }

    #[test]
    fn projects_lightbulb_temperature_and_skips_metadata_root() {
        let accessories = json!({
            "accessories": [
                {
                    "aid": 1,
                    "services": [
                        { "iid": 1, "type": "3E", "characteristics": [
                            { "iid": 5, "type": "23", "value": "Totem Bridge", "perms": ["pr"] }
                        ]},
                        { "iid": 8, "type": "A2", "characteristics": [
                            { "iid": 9, "type": "37", "value": "1.1.0", "perms": ["pr"] }
                        ]}
                    ]
                },
                {
                    "aid": 3,
                    "services": [
                        { "iid": 1, "type": "3E", "characteristics": [
                            { "iid": 5, "type": "23", "value": "Living Lamp", "perms": ["pr"] }
                        ]},
                        { "iid": 8, "type": "00000043-0000-1000-8000-0026BB765291", "characteristics": [
                            { "iid": 9, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] },
                            { "iid": 10, "type": "8", "value": 40, "perms": ["pr", "pw", "ev"] }
                        ]}
                    ]
                },
                {
                    "aid": 4,
                    "services": [
                        { "iid": 1, "type": "3E", "characteristics": [
                            { "iid": 5, "type": "23", "value": "Living Temp", "perms": ["pr"] }
                        ]},
                        { "iid": 8, "type": "8A", "characteristics": [
                            { "iid": 9, "type": "11", "value": 21.5, "perms": ["pr", "ev"] }
                        ]}
                    ]
                }
            ]
        });

        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        // The bridge root (only 3E + A2) is skipped.
        assert_eq!(projection.things().len(), 2);
        assert_eq!(projection.things()[0].path.as_str(), "/homekit/living-lamp");
        assert_eq!(projection.things()[1].path.as_str(), "/homekit/living-temp");
        assert_eq!(projection.subscription_ids().len(), 3);

        let updates = projection.initial_updates();
        assert!(updates
            .iter()
            .any(|u| u.schema == schemas::switch() && u.payload == json!({ "on": true })));
        assert!(updates
            .iter()
            .any(|u| u.schema == schemas::brightness() && u.payload == json!({ "level": 0.4 })));
        assert!(
            updates
                .iter()
                .any(|u| u.schema == schemas::temperature()
                    && u.payload == json!({ "celsius": 21.5 }))
        );

        let (body, normalized) = projection
            .write_body(
                &Path::new("/homekit/living-lamp").expect("path"),
                &schemas::brightness(),
                &json!({ "level": 0.75 }),
            )
            .expect("write body");
        assert_eq!(normalized, json!({ "level": 0.75 }));
        assert_eq!(body["characteristics"][0]["value"], json!(75));

        let facts = projection.event_updates(&json!({
            "characteristics": [{ "aid": 4, "iid": 9, "value": 23.5 }]
        }));
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].path.as_str(), "/homekit/living-temp");
        assert_eq!(facts[0].payload, json!({ "celsius": 23.5 }));
    }

    #[test]
    fn duplicate_names_are_disambiguated_with_aid() {
        let accessories = json!({
            "accessories": [
                { "aid": 2, "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Lamp", "perms": ["pr"] }]},
                    { "iid": 8, "type": "49", "characteristics": [
                        { "iid": 9, "type": "25", "value": false, "perms": ["pr", "pw"] }]}
                ]},
                { "aid": 5, "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Lamp", "perms": ["pr"] }]},
                    { "iid": 8, "type": "47", "characteristics": [
                        { "iid": 9, "type": "25", "value": false, "perms": ["pr", "pw"] }]}
                ]}
            ]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let paths: Vec<&str> = projection
            .things()
            .iter()
            .map(|t| t.path.as_str())
            .collect();
        assert_eq!(paths, vec!["/homekit/lamp", "/homekit/lamp-5"]);
    }

    #[test]
    fn enforces_accessory_cap() {
        let mut list = Vec::new();
        for aid in 1..=(MAX_ACCESSORIES as u64 + 1) {
            list.push(json!({ "aid": aid, "services": [] }));
        }
        let err = Projection::parse(&json!({ "accessories": list }), &prefix())
            .expect_err("must reject oversized accessory list");
        assert!(matches!(err, ProjectionError::TooManyAccessories));
    }

    #[test]
    fn contact_and_lock_payloads_are_normalized() {
        let accessories = json!({
            "accessories": [
                { "aid": 2, "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Front Door", "perms": ["pr"] }]},
                    { "iid": 8, "type": "80", "characteristics": [
                        { "iid": 9, "type": "6A", "value": 1, "perms": ["pr", "ev"] }]}
                ]},
                { "aid": 3, "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Front Lock", "perms": ["pr"] }]},
                    { "iid": 8, "type": "45", "characteristics": [
                        { "iid": 9, "type": "1D", "value": 1, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "1E", "value": 1, "perms": ["pr", "pw", "ev"] }]}
                ]}
            ]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert!(updates.iter().any(
            |u| u.schema == contact() && u.payload == json!({ "contact": false, "open": true })
        ));
        assert!(updates
            .iter()
            .any(|u| u.schema == lock() && u.payload == json!({ "locked": true, "state": 1 })));

        let (_, normalized) = projection
            .write_body(
                &Path::new("/homekit/front-lock").expect("path"),
                &lock(),
                &json!({ "locked": false }),
            )
            .expect("lock write");
        assert_eq!(normalized, json!({ "locked": false, "state": 0 }));
    }

    fn garage_door_accessory(door_state: u64) -> Value {
        json!({
            "accessories": [{
                "aid": 2,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Garage", "perms": ["pr"] }]},
                    { "iid": 8, "type": "41", "characteristics": [
                        { "iid": 9, "type": "E", "value": door_state, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "32", "value": 1, "perms": ["pr", "pw"] },
                        { "iid": 11, "type": "24", "value": false, "perms": ["pr", "ev"] }]}
                ]
            }]
        })
    }

    #[test]
    fn garage_door_states_map_to_normalized_cover_payloads() {
        for (code, label, position) in [
            (0u64, "open", 1.0),
            (1, "closed", 0.0),
            (2, "opening", 0.5),
            (3, "closing", 0.5),
            (4, "stopped", 0.5),
        ] {
            let projection =
                Projection::parse(&garage_door_accessory(code), &prefix()).expect("projection");
            let updates = projection.initial_updates();
            let cover = updates
                .iter()
                .find(|update| update.schema == schemas::cover())
                .expect("cover@1 Fact");
            assert_eq!(cover.payload["state"], json!(label), "door state {code}");
            assert_eq!(
                cover.payload["position"],
                json!(position),
                "door state {code}"
            );
        }

        // A transitional EVENT/1.0 push must replace a previously "closed" Fact.
        let projection =
            Projection::parse(&garage_door_accessory(1), &prefix()).expect("projection");
        let facts = projection.event_updates(&json!({
            "characteristics": [{ "aid": 2, "iid": 9, "value": 3 }]
        }));
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].schema, schemas::cover());
        assert_eq!(facts[0].payload["state"], json!("closing"));
        assert_eq!(facts[0].payload["position"], json!(0.5));
    }

    #[test]
    fn multi_service_accessory_isolates_writes_and_facts_per_service() {
        // One accessory with two garage doors and two lock mechanisms: the classic
        // "one Critical Ask actuates every door" hazard (C2).
        let accessories = json!({
            "accessories": [{
                "aid": 7,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Garage", "perms": ["pr"] }]},
                    { "iid": 8, "type": "41", "characteristics": [
                        { "iid": 9, "type": "E", "value": 1, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "32", "value": 1, "perms": ["pr", "pw"] }]},
                    { "iid": 11, "type": "41", "characteristics": [
                        { "iid": 12, "type": "E", "value": 0, "perms": ["pr", "ev"] },
                        { "iid": 13, "type": "32", "value": 0, "perms": ["pr", "pw"] }]},
                    { "iid": 20, "type": "45", "characteristics": [
                        { "iid": 21, "type": "1D", "value": 1, "perms": ["pr", "ev"] },
                        { "iid": 22, "type": "1E", "value": 1, "perms": ["pr", "pw"] }]},
                    { "iid": 30, "type": "45", "characteristics": [
                        { "iid": 31, "type": "1D", "value": 0, "perms": ["pr", "ev"] },
                        { "iid": 32, "type": "1E", "value": 0, "perms": ["pr", "pw"] }]}
                ]
            }]
        });

        let projection =
            Projection::parse(&accessories, &prefix()).expect("multi-service projection");
        let paths: Vec<&str> = projection
            .things()
            .iter()
            .map(|thing| thing.path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec![
                "/homekit/garage-svc8",
                "/homekit/garage-svc11",
                "/homekit/garage-svc20",
                "/homekit/garage-svc30",
            ]
        );
        for thing in projection.things() {
            assert_eq!(thing.accessory_id, 7);
        }
        assert_eq!(projection.things()[0].service_iid, 8);
        assert_eq!(projection.things()[3].service_iid, 30);

        // Structural invariant: no `(path, schema)` write key straddles services.
        for ops in projection.writes.values() {
            let services: BTreeSet<u64> = ops.iter().map(|op| op.service_iid).collect();
            assert_eq!(
                services.len(),
                1,
                "write ops must belong to exactly one HAP service"
            );
        }

        // Writing door 1 addresses door 1's TargetDoorState (iid 10) only.
        let (body, _) = projection
            .write_body(
                &Path::new("/homekit/garage-svc8").expect("path"),
                &schemas::cover(),
                &json!({ "position": 0.0 }),
            )
            .expect("door 1 write");
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(
            items.len(),
            1,
            "one Request must address exactly one characteristic"
        );
        assert_eq!(items[0]["aid"], json!(7));
        assert_eq!(items[0]["iid"], json!(10));
        assert_eq!(items[0]["value"], json!(1));
        assert!(
            items.iter().all(|item| item["iid"] != json!(13)),
            "door 2 must never be actuated by a door 1 Request"
        );

        // Writing lock 1 addresses lock 1's TargetLockState (iid 22) only.
        let (body, normalized) = projection
            .write_body(
                &Path::new("/homekit/garage-svc20").expect("path"),
                &lock(),
                &json!({ "locked": false }),
            )
            .expect("lock 1 write");
        assert_eq!(normalized, json!({ "locked": false, "state": 0 }));
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(22));
        assert!(
            items.iter().all(|item| item["iid"] != json!(32)),
            "lock 2 must never be actuated by a lock 1 Request"
        );

        // Initial retained Facts are per service, never merged.
        let updates = projection.initial_updates();
        fn fact<'a>(updates: &'a [FactUpdate], path: &str) -> &'a FactUpdate {
            updates
                .iter()
                .find(|update| update.path.as_str() == path)
                .unwrap_or_else(|| panic!("missing Fact for {path}"))
        }
        assert_eq!(
            fact(&updates, "/homekit/garage-svc8").payload["state"],
            json!("closed")
        );
        assert_eq!(
            fact(&updates, "/homekit/garage-svc11").payload["state"],
            json!("open")
        );
        assert_eq!(
            fact(&updates, "/homekit/garage-svc20").payload,
            json!({ "locked": true, "state": 1 })
        );
        assert_eq!(
            fact(&updates, "/homekit/garage-svc30").payload,
            json!({ "locked": false, "state": 0 })
        );
    }

    #[test]
    fn light_and_switch_services_on_one_accessory_do_not_share_writes() {
        let accessories = json!({
            "accessories": [{
                "aid": 9,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Ceiling", "perms": ["pr"] }]},
                    { "iid": 8, "type": "43", "characteristics": [
                        { "iid": 9, "type": "25", "value": false, "perms": ["pr", "pw", "ev"] },
                        { "iid": 10, "type": "8", "value": 20, "perms": ["pr", "pw", "ev"] }]},
                    { "iid": 11, "type": "49", "characteristics": [
                        { "iid": 12, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] }]}
                ]
            }]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let paths: Vec<&str> = projection
            .things()
            .iter()
            .map(|thing| thing.path.as_str())
            .collect();
        assert_eq!(
            paths,
            vec!["/homekit/ceiling-svc8", "/homekit/ceiling-svc11"]
        );

        let (body, _) = projection
            .write_body(
                &Path::new("/homekit/ceiling-svc8").expect("path"),
                &schemas::switch(),
                &json!({ "on": true }),
            )
            .expect("lightbulb switch write");
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(9));

        let (body, _) = projection
            .write_body(
                &Path::new("/homekit/ceiling-svc11").expect("path"),
                &schemas::switch(),
                &json!({ "on": false }),
            )
            .expect("switch write");
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(12));
    }

    #[test]
    fn lock_write_rejects_jammed_and_unknown_target_states() {
        let accessories = json!({
            "accessories": [{
                "aid": 3,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Front Lock", "perms": ["pr"] }]},
                    { "iid": 8, "type": "45", "characteristics": [
                        { "iid": 9, "type": "1D", "value": 1, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "1E", "value": 1, "perms": ["pr", "pw"] }]}
                ]
            }]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let path = Path::new("/homekit/front-lock").expect("path");

        // Jammed (2), unknown (3) and out-of-range targets must never fail open,
        // even when a contradictory `locked` boolean is also present.
        for payload in [
            json!({ "state": 2 }),
            json!({ "state": 3 }),
            json!({ "state": 9 }),
            json!({ "state": -1 }),
            json!({ "locked": false, "state": 2 }),
            json!({ "locked": true, "state": 3 }),
            json!({}),
        ] {
            assert!(
                projection.write_body(&path, &lock(), &payload).is_none(),
                "lock@1 {payload} must never encode a HAP write"
            );
        }

        let (body, normalized) = projection
            .write_body(&path, &lock(), &json!({ "state": 1 }))
            .expect("secured write");
        assert_eq!(normalized, json!({ "locked": true, "state": 1 }));
        assert_eq!(body["characteristics"][0]["value"], json!(1));

        let (_, normalized) = projection
            .write_body(&path, &lock(), &json!({ "state": 0 }))
            .expect("unsecured write");
        assert_eq!(normalized, json!({ "locked": false, "state": 0 }));
    }

    #[test]
    fn thermostat_writes_accept_partial_optional_fields() {
        let accessories = json!({
            "accessories": [{
                "aid": 4,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Hall Thermostat", "perms": ["pr"] }]},
                    { "iid": 8, "type": "4A", "characteristics": [
                        { "iid": 9, "type": "F", "value": 1, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "33", "value": 1, "perms": ["pr", "ev"] },
                        { "iid": 11, "type": "11", "value": 20.5, "perms": ["pr", "ev"] },
                        { "iid": 12, "type": "35", "value": 21.0, "perms": ["pr", "pw", "ev"] }]}
                ]
            }]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let path = Path::new("/homekit/hall-thermostat").expect("path");

        let (body, normalized) = projection
            .write_body(&path, &schemas::thermostat(), &json!({ "mode": "cool" }))
            .expect("mode-only write");
        assert_eq!(normalized, json!({ "mode": "cool" }));
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(10));

        let (body, normalized) = projection
            .write_body(
                &path,
                &schemas::thermostat(),
                &json!({ "target_celsius": 19.5 }),
            )
            .expect("target-only write");
        assert_eq!(normalized, json!({ "target_celsius": 19.5 }));
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(12));

        for payload in [
            json!({ "mode": "invalid" }),
            json!({ "mode": 7 }),
            json!({}),
        ] {
            assert!(
                projection
                    .write_body(&path, &schemas::thermostat(), &payload)
                    .is_none(),
                "thermostat@1 {payload} has no valid writable field"
            );
        }
    }

    /// Builds a single-service accessory named `name` on `aid`.
    fn accessory(
        aid: u64,
        name: &str,
        service_iid: u64,
        service_type: &str,
        chars: Value,
    ) -> Value {
        json!({
            "accessories": [{
                "aid": aid,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": name, "perms": ["pr"] }]},
                    { "iid": service_iid, "type": service_type, "characteristics": chars }
                ]
            }]
        })
    }

    fn fact<'a>(updates: &'a [FactUpdate], schema: &SchemaName) -> &'a FactUpdate {
        updates
            .iter()
            .find(|update| &update.schema == schema)
            .unwrap_or_else(|| panic!("missing Fact for {schema}"))
    }

    #[test]
    fn legacy_fan_service_uuid_is_never_projected_as_a_garage_door() {
        // HAP R2 assigns `41` to GarageDoorOpener; `40` is the legacy Fan service.
        // A hostile or buggy accessory advertising `40` must never become a Critical
        // `cover@1` Thing.
        let accessories = accessory(
            2,
            "Not A Door",
            8,
            "40",
            json!([
                { "iid": 9, "type": "E", "value": 1, "perms": ["pr", "ev"] },
                { "iid": 10, "type": "32", "value": 1, "perms": ["pr", "pw"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        assert!(
            projection.things().is_empty(),
            "the legacy Fan UUID must never project a cover@1 Thing"
        );
        assert!(projection.initial_updates().is_empty());
    }

    #[test]
    fn garage_door_projects_obstruction_and_target_state() {
        let projection =
            Projection::parse(&garage_door_accessory(1), &prefix()).expect("projection");
        let updates = projection.initial_updates();
        let cover = fact(&updates, &schemas::cover());
        assert_eq!(cover.payload["state"], json!("closed"));
        assert_eq!(cover.payload["position"], json!(0.0));
        assert_eq!(cover.payload["obstructed"], json!(false));
        assert_eq!(cover.payload["target_state"], json!("closed"));

        // An obstruction push must surface as `obstructed: true` on the same Thing.
        let facts = projection.event_updates(&json!({
            "characteristics": [{ "aid": 2, "iid": 11, "value": true }]
        }));
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0].payload["obstructed"], json!(true));

        // `target_state` is honoured; a position-only payload keeps working.
        let path = Path::new("/homekit/garage").expect("path");
        let (body, normalized) = projection
            .write_body(&path, &schemas::cover(), &json!({ "target_state": "open" }))
            .expect("target_state write");
        assert_eq!(normalized, json!({ "target_state": "open" }));
        assert_eq!(body["characteristics"][0]["value"], json!(0));

        let (body, _) = projection
            .write_body(&path, &schemas::cover(), &json!({ "position": 1.0 }))
            .expect("position write");
        assert_eq!(body["characteristics"][0]["value"], json!(0));

        // An unknown target must never move a physical barrier.
        for payload in [
            json!({ "target_state": "ajar" }),
            json!({ "target_state": 1 }),
            json!({}),
        ] {
            assert!(
                projection
                    .write_body(&path, &schemas::cover(), &payload)
                    .is_none(),
                "cover@1 {payload} must never encode a HAP write"
            );
        }
    }

    #[test]
    fn window_covering_projects_blind_and_writes_target_position_7c() {
        let accessories = accessory(
            3,
            "Patio Blind",
            8,
            "8C",
            json!([
                { "iid": 9, "type": "6D", "value": 40, "perms": ["pr", "ev"] },
                { "iid": 10, "type": "7C", "value": 100, "perms": ["pr", "pw", "ev"] },
                { "iid": 11, "type": "72", "value": 1, "perms": ["pr", "ev"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        let blind_fact = fact(&updates, &blind());
        assert_eq!(
            blind_fact.payload,
            json!({ "position": 40, "target_position": 100, "state": "opening" })
        );
        // A window covering is not a Critical physical barrier.
        assert!(!updates.iter().any(|u| u.schema == schemas::cover()));
        assert_eq!(projection.things()[0].schemas_accepted, vec![blind()]);

        // HAP `TargetPosition` is `7C`: the write must address iid 10, never `6B`.
        let (body, normalized) = projection
            .write_body(
                &Path::new("/homekit/patio-blind").expect("path"),
                &blind(),
                &json!({ "position": 75 }),
            )
            .expect("blind write");
        assert_eq!(normalized, json!({ "position": 75 }));
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(10));
        assert_eq!(items[0]["value"], json!(75));

        // Out-of-range positions are clamped into HAP's uint8 percentage range.
        let (body, normalized) = projection
            .write_body(
                &Path::new("/homekit/patio-blind").expect("path"),
                &blind(),
                &json!({ "position": 250 }),
            )
            .expect("clamped blind write");
        assert_eq!(normalized, json!({ "position": 100 }));
        assert_eq!(body["characteristics"][0]["value"], json!(100));

        for (code, label) in [
            (0u64, "closing"),
            (1, "opening"),
            (2, "stopped"),
            (9, "stopped"),
        ] {
            let facts = projection.event_updates(&json!({
                "characteristics": [{ "aid": 3, "iid": 11, "value": code }]
            }));
            assert_eq!(
                facts[0].payload["state"],
                json!(label),
                "PositionState {code}"
            );
        }
    }

    #[test]
    fn a_6b_characteristic_is_never_treated_as_target_position() {
        // `6B` is not HAP `TargetPosition` (`7C`); a WindowCovering that only exposes
        // it must stay read-only instead of being written to the wrong iid.
        let accessories = accessory(
            3,
            "Odd Blind",
            8,
            "8C",
            json!([
                { "iid": 9, "type": "6D", "value": 10, "perms": ["pr", "ev"] },
                { "iid": 10, "type": "6B", "value": 10, "perms": ["pr", "pw"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        assert!(projection.things()[0].schemas_accepted.is_empty());
        assert!(projection
            .write_body(
                &Path::new("/homekit/odd-blind").expect("path"),
                &blind(),
                &json!({ "position": 50 })
            )
            .is_none());
    }

    #[test]
    fn colour_lightbulb_projects_color_and_color_temp() {
        let accessories = accessory(
            4,
            "Kitchen Lamp",
            8,
            "43",
            json!([
                { "iid": 9, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] },
                { "iid": 10, "type": "8", "value": 50, "perms": ["pr", "pw", "ev"] },
                { "iid": 11, "type": "13", "value": 120.0, "perms": ["pr", "pw", "ev"] },
                { "iid": 12, "type": "2F", "value": 80.0, "perms": ["pr", "pw", "ev"] },
                { "iid": 13, "type": "CE", "value": 250, "perms": ["pr", "pw", "ev"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert_eq!(
            fact(&updates, &color()).payload,
            json!({ "hue": 120.0, "saturation": 80.0 })
        );
        // 250 mireds -> 4000 K.
        assert_eq!(
            fact(&updates, &schemas::color_temp()).payload,
            json!({ "mireds": 250, "kelvin": 4000 })
        );

        let path = Path::new("/homekit/kitchen-lamp").expect("path");
        let plan = projection
            .write_plan(
                &path,
                &color(),
                &json!({ "hue": 400.0, "saturation": -5.0 }),
            )
            .expect("colour write");
        assert!(plan.complete, "a hue+saturation write is complete");
        assert_eq!(plan.normalized, json!({ "hue": 360.0, "saturation": 0.0 }));
        let items = plan.body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["iid"], json!(11));
        assert_eq!(items[0]["value"], json!(360.0));
        assert_eq!(items[1]["iid"], json!(12));
        assert_eq!(items[1]["value"], json!(0.0));

        // A hue-only write skips `Saturation` and must be reported as incomplete so
        // the caller never echoes a partial retained Fact.
        let plan = projection
            .write_plan(&path, &color(), &json!({ "hue": 10.0 }))
            .expect("hue-only write");
        assert!(!plan.complete);
        assert_eq!(
            plan.body["characteristics"]
                .as_array()
                .expect("array")
                .len(),
            1
        );

        // Kelvin -> mireds, clamped to the HAP 140..=500 range.
        let (body, normalized) = projection
            .write_body(&path, &schemas::color_temp(), &json!({ "kelvin": 2000 }))
            .expect("kelvin write");
        assert_eq!(body["characteristics"][0]["value"], json!(500));
        assert_eq!(normalized, json!({ "mireds": 500, "kelvin": 2000 }));

        let (body, _) = projection
            .write_body(&path, &schemas::color_temp(), &json!({ "mireds": 100 }))
            .expect("mireds write");
        assert_eq!(body["characteristics"][0]["value"], json!(140));

        for payload in [json!({}), json!({ "kelvin": 0 }), json!({ "kelvin": -5 })] {
            assert!(
                projection
                    .write_body(&path, &schemas::color_temp(), &payload)
                    .is_none(),
                "color_temp@1 {payload} must never encode a HAP write"
            );
        }
    }

    #[test]
    fn fan_projects_active_and_rotation_speed() {
        let accessories = accessory(
            5,
            "Bedroom Fan",
            8,
            "B7",
            json!([
                { "iid": 9, "type": "B0", "value": 1, "perms": ["pr", "pw", "ev"] },
                { "iid": 10, "type": "29", "value": 66.5, "perms": ["pr", "pw", "ev"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert_eq!(
            fact(&updates, &fan()).payload,
            json!({ "on": true, "speed": 66.5 })
        );

        let path = Path::new("/homekit/bedroom-fan").expect("path");
        let plan = projection
            .write_plan(&path, &fan(), &json!({ "on": false, "speed": 150.0 }))
            .expect("fan write");
        assert!(plan.complete);
        assert_eq!(plan.normalized, json!({ "on": false, "speed": 100.0 }));
        let items = plan.body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["iid"], json!(9));
        assert_eq!(items[0]["value"], json!(0));
        assert_eq!(items[1]["iid"], json!(10));
        assert_eq!(items[1]["value"], json!(100.0));

        // `on` alone is a legal but incomplete write: only `Active` is sent.
        let plan = projection
            .write_plan(&path, &fan(), &json!({ "on": true }))
            .expect("fan on-only write");
        assert!(!plan.complete);
        let items = plan.body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(9));

        assert!(projection
            .write_body(&path, &fan(), &json!({ "speed": "fast" }))
            .is_none());
    }

    #[test]
    fn outlet_projects_on_and_in_use_and_writes_only_on() {
        let accessories = accessory(
            6,
            "Living Outlet",
            8,
            "47",
            json!([
                { "iid": 9, "type": "25", "value": false, "perms": ["pr", "pw", "ev"] },
                { "iid": 10, "type": "26", "value": true, "perms": ["pr", "ev"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert_eq!(
            fact(&updates, &outlet()).payload,
            json!({ "on": false, "in_use": true })
        );
        // An Outlet is not a plain Switch: it never projects `switch@1`.
        assert!(!updates.iter().any(|u| u.schema == schemas::switch()));

        let (body, normalized) = projection
            .write_body(
                &Path::new("/homekit/living-outlet").expect("path"),
                &outlet(),
                &json!({ "on": true }),
            )
            .expect("outlet write");
        assert_eq!(normalized, json!({ "on": true }));
        let items = body["characteristics"].as_array().expect("array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["iid"], json!(9));
        assert_eq!(items[0]["value"], json!(true));

        // `in_use` is read-only, so a payload carrying only `in_use` writes nothing.
        assert!(projection
            .write_body(
                &Path::new("/homekit/living-outlet").expect("path"),
                &outlet(),
                &json!({ "in_use": true })
            )
            .is_none());
    }

    #[test]
    fn battery_service_is_emitted_but_never_writable() {
        let accessories = accessory(
            7,
            "Door Sensor",
            8,
            "96",
            json!([
                { "iid": 9, "type": "68", "value": 82, "perms": ["pr", "ev"] },
                { "iid": 10, "type": "8F", "value": 1, "perms": ["pr", "ev"] },
                { "iid": 11, "type": "79", "value": 0, "perms": ["pr", "ev"] }
            ]),
        );
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert_eq!(
            fact(&updates, &battery()).payload,
            json!({ "level": 82, "charging": true, "low": false })
        );
        assert!(projection.things()[0].schemas_accepted.is_empty());
        assert!(!writable_schemas().contains(&battery()));
        assert!(emitted_schemas().contains(&battery()));

        // HAP `ChargingState` 2 (not chargeable) and `StatusLowBattery` 1 (low).
        let facts = projection.event_updates(&json!({
            "characteristics": [
                { "aid": 7, "iid": 10, "value": 2 },
                { "aid": 7, "iid": 11, "value": 1 },
                { "aid": 7, "iid": 9, "value": 250 }
            ]
        }));
        assert_eq!(facts.len(), 1);
        assert_eq!(
            facts[0].payload,
            json!({ "level": 100, "charging": false, "low": true })
        );
    }

    #[test]
    fn occupancy_and_motion_sensors_project_distinct_read_only_schemas() {
        let accessories = json!({
            "accessories": [{
                "aid": 8,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Hall", "perms": ["pr"] }]},
                    { "iid": 8, "type": "86", "characteristics": [
                        { "iid": 9, "type": "71", "value": 1, "perms": ["pr", "ev"] }]},
                    { "iid": 11, "type": "85", "characteristics": [
                        { "iid": 12, "type": "22", "value": true, "perms": ["pr", "ev"] }]}
                ]
            }]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert_eq!(
            fact(&updates, &schemas::occupancy()).payload,
            json!({ "occupied": true })
        );
        assert_eq!(
            fact(&updates, &motion()).payload,
            json!({ "detected": true })
        );
        for thing in projection.things() {
            assert!(
                thing.schemas_accepted.is_empty(),
                "sensor services must never accept a Request"
            );
        }
        assert!(!writable_schemas().contains(&schemas::occupancy()));
        assert!(!writable_schemas().contains(&motion()));
    }

    #[test]
    fn rejects_a_hostile_accessory_database_at_every_bound() {
        // Too many services on one accessory.
        let mut services = vec![json!({ "iid": 1, "type": "3E", "characteristics": [] })];
        for iid in 2..=(MAX_SERVICES_PER_ACCESSORY as u64 + 2) {
            services.push(json!({ "iid": iid, "type": "8A", "characteristics": [
                { "iid": iid + 1000, "type": "11", "value": 20.0, "perms": ["pr", "ev"] }
            ]}));
        }
        let err = Projection::parse(
            &json!({ "accessories": [{ "aid": 1, "services": services }] }),
            &prefix(),
        )
        .expect_err("oversized service list must be rejected");
        assert!(matches!(err, ProjectionError::TooManyServices { aid: 1 }));

        // Too many characteristics on one service.
        let mut characteristics = Vec::new();
        for iid in 1..=(MAX_CHARACTERISTICS_PER_SERVICE as u64 + 1) {
            characteristics
                .push(json!({ "iid": iid, "type": "11", "value": 20.0, "perms": ["pr"] }));
        }
        let err = Projection::parse(
            &json!({ "accessories": [{ "aid": 2, "services": [
                { "iid": 8, "type": "8A", "characteristics": characteristics }
            ]}]}),
            &prefix(),
        )
        .expect_err("oversized characteristic list must be rejected");
        assert!(matches!(
            err,
            ProjectionError::TooManyCharacteristics { aid: 2, .. }
        ));

        // Too many projected bindings: every colour lightbulb service contributes four
        // Totem schemas, so a few accessories of maximum size cross MAX_BINDINGS.
        let mut list = Vec::new();
        for aid in 1..=20u64 {
            let mut services = Vec::with_capacity(MAX_SERVICES_PER_ACCESSORY);
            for index in 0..MAX_SERVICES_PER_ACCESSORY as u64 {
                let base = 100 + index * 10;
                services.push(json!({
                    "iid": index + 2,
                    "type": "43",
                    "characteristics": [
                        { "iid": base, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] },
                        { "iid": base + 1, "type": "8", "value": 50, "perms": ["pr", "pw", "ev"] },
                        { "iid": base + 2, "type": "13", "value": 10.0, "perms": ["pr", "pw", "ev"] },
                        { "iid": base + 3, "type": "2F", "value": 10.0, "perms": ["pr", "pw", "ev"] },
                        { "iid": base + 4, "type": "CE", "value": 250, "perms": ["pr", "pw", "ev"] }
                    ],
                }));
            }
            list.push(json!({ "aid": aid, "services": services }));
        }
        let err = Projection::parse(&json!({ "accessories": list }), &prefix())
            .expect_err("an unbounded binding table must be rejected");
        assert!(matches!(err, ProjectionError::TooManyBindings));
    }

    #[test]
    fn honours_only_the_bounded_prefix_of_one_event_payload() {
        let projection = Projection::parse(
            &accessory(
                9,
                "Patio Temp",
                8,
                "8A",
                json!([{ "iid": 9, "type": "11", "value": 20.0, "perms": ["pr", "ev"] }]),
            ),
            &prefix(),
        )
        .expect("projection");

        // The last update beyond MAX_UPDATES_PER_EVENT must be ignored, so the
        // retained value stays the last *bounded* one.
        let mut changes = Vec::with_capacity(MAX_UPDATES_PER_EVENT + 1);
        for index in 0..MAX_UPDATES_PER_EVENT {
            changes.push(json!({ "aid": 9, "iid": 9, "value": 20.0 + index as f64 }));
        }
        changes.push(json!({ "aid": 9, "iid": 9, "value": -100.0 }));
        let facts = projection.event_updates(&json!({ "characteristics": changes }));
        assert_eq!(facts.len(), 1);
        assert_eq!(
            facts[0].payload["celsius"],
            json!(20.0 + (MAX_UPDATES_PER_EVENT - 1) as f64)
        );
    }

    #[test]
    fn boolean_characteristics_accept_numeric_encodings() {
        let projection = Projection::parse(
            &accessory(
                10,
                "Numeric Outlet",
                8,
                "47",
                json!([
                    { "iid": 9, "type": "25", "value": 1, "perms": ["pr", "pw", "ev"] },
                    { "iid": 10, "type": "26", "value": 0, "perms": ["pr", "ev"] }
                ]),
            ),
            &prefix(),
        )
        .expect("projection");
        assert_eq!(
            fact(&projection.initial_updates(), &outlet()).payload,
            json!({ "on": true, "in_use": false })
        );
    }

    #[test]
    fn duplicate_instance_identifiers_cannot_cross_contaminate_roles() {
        // HAP `iid`s are unique within an accessory. A hostile database reusing one
        // must not let two different characteristics share a single `(aid, iid)` key.
        let accessories = json!({
            "accessories": [{
                "aid": 12,
                "services": [
                    { "iid": 1, "type": "3E", "characteristics": [
                        { "iid": 5, "type": "23", "value": "Confused", "perms": ["pr"] }]},
                    { "iid": 8, "type": "49", "characteristics": [
                        { "iid": 9, "type": "25", "value": true, "perms": ["pr", "pw", "ev"] },
                        // Same iid as `On`, different type: must be ignored.
                        { "iid": 9, "type": "6A", "value": 1, "perms": ["pr", "ev"] }]}
                ]
            }]
        });
        let projection = Projection::parse(&accessories, &prefix()).expect("projection");
        let updates = projection.initial_updates();
        assert_eq!(updates.len(), 1, "only the first `iid` may project a Fact");
        assert_eq!(updates[0].payload, json!({ "on": true }));
    }

    #[test]
    fn mireds_and_kelvin_round_trip_inside_the_hap_range() {
        for mireds in [
            MIN_COLOR_TEMPERATURE_MIREDS,
            250,
            MAX_COLOR_TEMPERATURE_MIREDS,
        ] {
            let kelvin = mireds_to_kelvin(mireds);
            assert_eq!(
                color_temperature_mireds(&json!({ "kelvin": kelvin })),
                Some(mireds)
            );
        }
        assert_eq!(
            color_temperature_mireds(&json!({ "mireds": 1 })),
            Some(MIN_COLOR_TEMPERATURE_MIREDS)
        );
        assert_eq!(
            color_temperature_mireds(&json!({ "mireds": 10_000 })),
            Some(MAX_COLOR_TEMPERATURE_MIREDS)
        );
        assert_eq!(color_temperature_mireds(&json!({ "kelvin": 0 })), None);
        assert_eq!(color_temperature_mireds(&json!({})), None);
    }
}
