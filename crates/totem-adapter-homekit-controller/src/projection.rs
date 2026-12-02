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

/// HAP `Outlet` service (HAP R2 Chapter 8).
const SERVICE_OUTLET: &str = "47";
/// HAP `OccupancySensor` service.
const SERVICE_OCCUPANCY_SENSOR: &str = "86";
/// HAP `GarageDoorOpener` service.
const SERVICE_GARAGE_DOOR_OPENER: &str = "40";
/// HAP `WindowCovering` service.
const SERVICE_WINDOW_COVERING: &str = "8C";

/// HAP `OccupancyDetected` characteristic (0 = not occupied, 1 = occupied).
const CHAR_OCCUPANCY_DETECTED: &str = "71";
/// HAP `CurrentDoorState` characteristic (0 open, 1 closed, 2 opening, 3 closing,
/// 4 stopped).
const CHAR_CURRENT_DOOR_STATE: &str = "E";
/// HAP `TargetDoorState` characteristic (0 open, 1 closed).
const CHAR_TARGET_DOOR_STATE: &str = "32";
/// HAP `CurrentPosition` characteristic (0..=100).
const CHAR_CURRENT_POSITION: &str = "6D";
/// HAP `TargetPosition` characteristic (0..=100).
const CHAR_TARGET_POSITION: &str = "6B";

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

/// Schemas this projector can accept as Totem Requests (writable HAP characteristics).
pub fn writable_schemas() -> Vec<SchemaName> {
    vec![
        schemas::switch(),
        schemas::brightness(),
        lock(),
        schemas::cover(),
        schemas::thermostat(),
    ]
}

/// Schemas this projector can emit as Totem Facts.
pub fn emitted_schemas() -> Vec<SchemaName> {
    vec![
        schemas::switch(),
        schemas::brightness(),
        schemas::temperature(),
        schemas::humidity(),
        schemas::occupancy(),
        contact(),
        lock(),
        schemas::cover(),
        schemas::thermostat(),
    ]
}

/// Normalizes a HAP UUID string to short canonical uppercase hex without leading zeros.
///
/// Accepts `"43"`, `"f"`, `"00000043-0000-1000-8000-0026BB765291"` and rejects
/// anything else (including over-long or non-hex identifiers).
pub fn normalize_hap_uuid(raw: &str) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    let short = if upper.len() == 36 && upper.ends_with("-0000-1000-8000-0026BB765291") {
        upper[..8].to_string()
    } else if !upper.is_empty() && upper.len() <= 8 {
        upper
    } else {
        return None;
    };
    if !short.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let trimmed = short.trim_start_matches('0');
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_string())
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
    SwitchOn,
    Brightness,
    Celsius,
    Percent,
    Motion,
    Occupancy,
    ContactState,
    LockCurrent,
    LockTarget,
    CoverPosition,
    CoverDoorState,
    ThermoCurrentMode,
    ThermoTargetMode,
    ThermoTargetTemp,
}

/// Encoder turning a normalized Totem payload into a HAP characteristic value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteEncoder {
    /// `switch@1` `{ on }` -> HAP `On` boolean.
    SwitchOn,
    /// `brightness@1` `{ level }` (0.0..=1.0) -> HAP `Brightness` integer 0..=100.
    Brightness,
    /// `lock@1` `{ locked }` -> HAP `TargetLockState` (1 locked / 0 unlocked).
    LockTarget,
    /// `cover@1` `{ position }` -> HAP `TargetPosition` 0..=100.
    CoverPosition,
    /// `cover@1` `{ position }` -> HAP `TargetDoorState` (0 open / 1 closed).
    CoverDoorTarget,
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
            Self::Brightness => {
                let level = payload.get("level").and_then(as_number)?;
                let clamped = level.clamp(0.0, 1.0);
                Some(json!((clamped * 100.0).round() as u64))
            }
            Self::LockTarget => {
                let locked = lock_target_state(payload)?;
                Some(json!(u64::from(locked)))
            }
            Self::CoverPosition => {
                let position = payload.get("position").and_then(as_number)?;
                Some(json!((position.clamp(0.0, 1.0) * 100.0).round() as u64))
            }
            Self::CoverDoorTarget => {
                let position = payload.get("position").and_then(as_number)?.clamp(0.0, 1.0);
                // HAP TargetDoorState: 0 = open, 1 = closed.
                Some(json!(if position >= 0.5 { 0 } else { 1 }))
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
            Self::Brightness => {
                let level = payload.get("level").and_then(as_number)?.clamp(0.0, 1.0);
                Some(json!({ "level": level }))
            }
            Self::LockTarget => {
                let locked = lock_target_state(payload)?;
                Some(json!({ "locked": locked, "state": u64::from(locked) }))
            }
            Self::CoverPosition | Self::CoverDoorTarget => {
                let position = payload.get("position").and_then(as_number)?.clamp(0.0, 1.0);
                Some(json!({ "position": position }))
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
    pub fn write_body(
        &self,
        path: &Path,
        schema: &SchemaName,
        payload: &Value,
    ) -> Option<(Value, Value)> {
        let ops = self
            .writes
            .get(&(path.as_str().to_string(), schema.clone()))?;
        if ops.is_empty() {
            return None;
        }

        let mut characteristics = Vec::with_capacity(ops.len());
        let mut normalized = Map::new();
        for op in ops {
            let Some(value) = op.encoder.encode(payload) else {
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
        Some((
            json!({ "characteristics": characteristics }),
            Value::Object(normalized),
        ))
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
            "temperature" => json!({ "celsius": as_number(get(FieldRole::Celsius)?)? }),
            "humidity" => {
                let percent = as_number(get(FieldRole::Percent)?)?.clamp(0.0, 100.0);
                json!({ "percent": percent })
            }
            "occupancy" => {
                let occupied = match get(FieldRole::Occupancy) {
                    Some(value) => value.as_u64()? != 0,
                    None => get(FieldRole::Motion)?.as_bool()?,
                };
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
                if let Some(position) = get(FieldRole::CoverPosition) {
                    let normalized = (as_number(position)? / 100.0).clamp(0.0, 1.0);
                    json!({
                        "position": normalized,
                        "state": if normalized > 0.0 { "open" } else { "closed" },
                    })
                } else {
                    // Garage doors only expose `CurrentDoorState`. Every HAP value
                    // 0..=4 maps to a distinct Totem state so a transitional push
                    // never leaves a stale "closed" Fact behind.
                    let door = get(FieldRole::CoverDoorState)?.as_u64()?;
                    let label = door_state_label(door)?;
                    let position = match door {
                        0 => 1.0,
                        1 => 0.0,
                        // Opening/closing/stopped: the true travel position is
                        // unknown, so report mid-position like other Totem adapters.
                        _ => 0.5,
                    };
                    json!({ "position": position, "state": label })
                }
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
        }
        hap_uuid::SWITCH | SERVICE_OUTLET => {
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
            schemas::occupancy(),
            FieldRole::Motion,
            chars.get(hap_uuid::MOTION_DETECTED),
        ),
        SERVICE_OCCUPANCY_SENSOR => add_field(
            &mut groups,
            schemas::occupancy(),
            FieldRole::Occupancy,
            chars.get(CHAR_OCCUPANCY_DETECTED),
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
        SERVICE_GARAGE_DOOR_OPENER => {
            add_field(
                &mut groups,
                schemas::cover(),
                FieldRole::CoverDoorState,
                chars.get(CHAR_CURRENT_DOOR_STATE),
            );
            add_write(
                &mut write_ops,
                schemas::cover(),
                aid,
                service_iid,
                chars.get(CHAR_TARGET_DOOR_STATE),
                WriteEncoder::CoverDoorTarget,
            );
        }
        SERVICE_WINDOW_COVERING => {
            add_field(
                &mut groups,
                schemas::cover(),
                FieldRole::CoverPosition,
                chars.get(CHAR_CURRENT_POSITION),
            );
            add_write(
                &mut write_ops,
                schemas::cover(),
                aid,
                service_iid,
                chars.get(CHAR_TARGET_POSITION),
                WriteEncoder::CoverPosition,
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
        FieldRole::SwitchOn | FieldRole::Motion => raw.as_bool().map(Value::Bool),
        FieldRole::Brightness
        | FieldRole::Celsius
        | FieldRole::Percent
        | FieldRole::ThermoTargetTemp => as_number(raw).map(|n| json!(n)),
        FieldRole::Occupancy
        | FieldRole::ContactState
        | FieldRole::LockCurrent
        | FieldRole::LockTarget
        | FieldRole::CoverPosition
        | FieldRole::CoverDoorState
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
                    { "iid": 8, "type": "40", "characteristics": [
                        { "iid": 9, "type": "E", "value": door_state, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "32", "value": 1, "perms": ["pr", "pw"] }]}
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
                    { "iid": 8, "type": "40", "characteristics": [
                        { "iid": 9, "type": "E", "value": 1, "perms": ["pr", "ev"] },
                        { "iid": 10, "type": "32", "value": 1, "perms": ["pr", "pw"] }]},
                    { "iid": 11, "type": "40", "characteristics": [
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
}
