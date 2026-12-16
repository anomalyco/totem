//! Pure parsing of Google Nest SDM device documents.
//!
//! Everything here is a total, deterministic function of its arguments. A document arrives as
//! bytes or as a [`serde_json::Value`] and leaves as validated values; nothing opens a socket,
//! reads a clock or holds a credential.
//!
//! # The trust boundary
//!
//! Every string the cloud supplies is treated as hostile:
//!
//! - a device resource name must be exactly `enterprises/{project}/devices/{id}` with an id of
//!   bounded length from `[A-Za-z0-9_-]`, and the project must equal the one the adapter was
//!   configured with;
//! - a mode, HVAC status, eco mode or fan mode is mapped by exact match, never passed through, so
//!   an unknown value simply drops the field rather than becoming an actionable string;
//! - a temperature, humidity or setpoint is a finite JSON number inside a plausibility bound,
//!   never a string or a boolean;
//! - a timestamp is validated as an RFC 3339-shaped string before it can enter a `date-time`
//!   payload field, and a UUID is validated as 36 hexadecimal characters before it can become a
//!   `ring_id`.
//!
//! # Traits this crate understands
//!
//! | Trait | Fields | Wrath surface |
//! | --- | --- | --- |
//! | `sdm.devices.traits.Temperature` | `ambientTemperatureCelsius` | `temperature@1` |
//! | `sdm.devices.traits.Humidity` | `ambientHumidityPercent` | `humidity@1` |
//! | `sdm.devices.traits.ThermostatMode` | `mode` | `thermostat@1` |
//! | `sdm.devices.traits.ThermostatTemperatureSetpoint` | `heatCelsius`, `coolCelsius` | `thermostat@1` |
//! | `sdm.devices.traits.ThermostatHvac` | `status` | `thermostat@1` |
//! | `sdm.devices.traits.ThermostatEco` | `mode` | `thermostat@1` |
//! | `sdm.devices.traits.Fan` | `timerMode` | `thermostat@1` |
//! | `sdm.devices.traits.Connectivity` | `status` | `thermostat@1` |
//! | `sdm.devices.traits.Info` | `customName` | `name@1` |
//!
//! A trait this table does not name is ignored. That is deliberate: publishing a field whose
//! meaning this crate has not verified would be worse than not publishing it.

use std::fmt;

use serde_json::Value;

/// Largest SDM device-list or device document accepted, in bytes.
pub const MAX_DEVICE_DOCUMENT_BYTES: usize = 1024 * 1024;

/// Longest device resource name accepted, in bytes.
pub const MAX_RESOURCE_NAME_LEN: usize = 256;

/// Longest device id accepted, in bytes.
pub const MAX_DEVICE_ID_LEN: usize = 128;

/// Longest project id accepted, in bytes.
pub const MAX_PROJECT_ID_LEN: usize = 64;

/// Lowest plausible ambient temperature accepted, in degrees Celsius.
pub const MIN_AMBIENT_CELSIUS: f64 = -60.0;

/// Highest plausible ambient temperature accepted, in degrees Celsius.
pub const MAX_AMBIENT_CELSIUS: f64 = 100.0;

/// Lowest plausible setpoint accepted, in degrees Celsius.
pub const MIN_SETPOINT_CELSIUS: f64 = 9.0;

/// Highest plausible setpoint accepted, in degrees Celsius.
pub const MAX_SETPOINT_CELSIUS: f64 = 32.0;

/// Largest number of event traits read from one Pub/Sub update.
pub const MAX_EVENT_TRAITS: usize = 32;

/// Trait key of the ambient-temperature trait.
pub const TRAIT_TEMPERATURE: &str = "sdm.devices.traits.Temperature";

/// Trait key of the ambient-humidity trait.
pub const TRAIT_HUMIDITY: &str = "sdm.devices.traits.Humidity";

/// Trait key of the thermostat-mode trait.
pub const TRAIT_THERMOSTAT_MODE: &str = "sdm.devices.traits.ThermostatMode";

/// Trait key of the thermostat setpoint trait.
pub const TRAIT_THERMOSTAT_SETPOINT: &str = "sdm.devices.traits.ThermostatTemperatureSetpoint";

/// Trait key of the thermostat HVAC-status trait.
pub const TRAIT_THERMOSTAT_HVAC: &str = "sdm.devices.traits.ThermostatHvac";

/// Trait key of the thermostat eco trait.
pub const TRAIT_THERMOSTAT_ECO: &str = "sdm.devices.traits.ThermostatEco";

/// Trait key of the fan trait.
pub const TRAIT_FAN: &str = "sdm.devices.traits.Fan";

/// Trait key of the connectivity trait.
pub const TRAIT_CONNECTIVITY: &str = "sdm.devices.traits.Connectivity";

/// SDM device type of a thermostat.
pub const DEVICE_TYPE_THERMOSTAT: &str = "sdm.devices.types.THERMOSTAT";

/// SDM device type of a camera.
pub const DEVICE_TYPE_CAMERA: &str = "sdm.devices.types.CAMERA";

/// SDM device type of a doorbell.
pub const DEVICE_TYPE_DOORBELL: &str = "sdm.devices.types.DOORBELL";

/// SDM device type of a display.
pub const DEVICE_TYPE_DISPLAY: &str = "sdm.devices.types.DISPLAY";

/// Everything that can go wrong turning an SDM document into validated values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdmError {
    /// The document exceeded [`MAX_DEVICE_DOCUMENT_BYTES`].
    BodyTooLarge,
    /// The document was not valid JSON.
    MalformedJson,
    /// A required object member was absent.
    MissingField(&'static str),
    /// A member had the wrong JSON shape.
    MalformedField(&'static str),
    /// A resource name was not `enterprises/{project}/devices/{id}`.
    InvalidResourceName,
    /// A resource named a project other than the configured one.
    UnknownProject,
    /// A device id or project id was empty, over-long or used a forbidden byte.
    InvalidIdentifier,
}

impl fmt::Display for SdmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BodyTooLarge => write!(f, "SDM document exceeds the size cap"),
            Self::MalformedJson => write!(f, "SDM document is not valid JSON"),
            Self::MissingField(name) => write!(f, "SDM document is missing {name}"),
            Self::MalformedField(name) => {
                write!(f, "SDM document field {name} has the wrong shape")
            }
            Self::InvalidResourceName => write!(f, "SDM resource name is malformed"),
            Self::UnknownProject => write!(f, "SDM resource names a different project"),
            Self::InvalidIdentifier => write!(f, "SDM identifier is empty, over-long or invalid"),
        }
    }
}

impl std::error::Error for SdmError {}

/// The two device families this adapter projects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceKind {
    /// A thermostat.
    Thermostat,
    /// A camera, doorbell or display; all three expose camera events.
    Camera,
}

impl DeviceKind {
    /// Stable key segment used under the adapter's owned prefix.
    #[must_use]
    pub fn segment(self) -> &'static str {
        match self {
            Self::Thermostat => "thermostat",
            Self::Camera => "camera",
        }
    }

    /// Maps an SDM `type` string onto a family, or `None` for a device this crate ignores.
    #[must_use]
    pub fn from_sdm_type(value: &str) -> Option<Self> {
        match value {
            DEVICE_TYPE_THERMOSTAT => Some(Self::Thermostat),
            DEVICE_TYPE_CAMERA | DEVICE_TYPE_DOORBELL | DEVICE_TYPE_DISPLAY => Some(Self::Camera),
            _ => None,
        }
    }
}

/// A Nest thermostat mode, mapped onto the canonical `thermostat@1` spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ThermostatMode {
    /// Heating only.
    Heat,
    /// Cooling only.
    Cool,
    /// A single range covering both heating and cooling.
    HeatCool,
    /// The system is off.
    Off,
}

impl ThermostatMode {
    /// Parses an SDM `ThermostatMode.mode` value by exact match.
    #[must_use]
    pub fn from_sdm(value: &str) -> Option<Self> {
        match value {
            "HEAT" => Some(Self::Heat),
            "COOL" => Some(Self::Cool),
            "HEATCOOL" => Some(Self::HeatCool),
            "OFF" => Some(Self::Off),
            _ => None,
        }
    }

    /// Parses the canonical `thermostat@1` spelling.
    #[must_use]
    pub fn from_canonical(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "heat" => Some(Self::Heat),
            "cool" => Some(Self::Cool),
            "heat_cool" | "heatcool" | "heat-cool" | "auto" => Some(Self::HeatCool),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// The canonical `thermostat@1` spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Heat => "heat",
            Self::Cool => "cool",
            Self::HeatCool => "heat_cool",
            Self::Off => "off",
        }
    }

    /// The SDM wire spelling used by `ThermostatMode.SetMode`.
    #[must_use]
    pub fn as_sdm(self) -> &'static str {
        match self {
            Self::Heat => "HEAT",
            Self::Cool => "COOL",
            Self::HeatCool => "HEATCOOL",
            Self::Off => "OFF",
        }
    }
}

/// A Nest HVAC status, mapped onto the canonical `thermostat@1` `hvac_action` spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HvacStatus {
    /// The system is actively heating.
    Heating,
    /// The system is actively cooling.
    Cooling,
    /// The system is idle or off.
    Off,
}

impl HvacStatus {
    /// Parses an SDM `ThermostatHvac.status` value by exact match.
    #[must_use]
    pub fn from_sdm(value: &str) -> Option<Self> {
        match value {
            "HEATING" => Some(Self::Heating),
            "COOLING" => Some(Self::Cooling),
            "OFF" => Some(Self::Off),
            _ => None,
        }
    }

    /// The canonical `hvac_action` spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Heating => "heating",
            Self::Cooling => "cooling",
            Self::Off => "off",
        }
    }
}

/// A Nest eco mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EcoMode {
    /// Eco is on.
    ManualEco,
    /// Eco is off.
    Off,
}

impl EcoMode {
    /// Parses an SDM `ThermostatEco.mode` value by exact match.
    #[must_use]
    pub fn from_sdm(value: &str) -> Option<Self> {
        match value {
            "MANUAL_ECO" => Some(Self::ManualEco),
            "OFF" => Some(Self::Off),
            _ => None,
        }
    }

    /// The SDM wire spelling used by `ThermostatEco.SetMode`.
    #[must_use]
    pub fn as_sdm(self) -> &'static str {
        match self {
            Self::ManualEco => "MANUAL_ECO",
            Self::Off => "OFF",
        }
    }

    /// Whether eco is on.
    #[must_use]
    pub fn is_on(self) -> bool {
        matches!(self, Self::ManualEco)
    }
}

/// A Nest fan timer mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FanTimerMode {
    /// The fan timer is running.
    On,
    /// The fan timer is off.
    Off,
}

impl FanTimerMode {
    /// Parses an SDM `Fan.timerMode` value by exact match.
    #[must_use]
    pub fn from_sdm(value: &str) -> Option<Self> {
        match value {
            "ON" => Some(Self::On),
            "OFF" => Some(Self::Off),
            _ => None,
        }
    }

    /// The canonical spelling carried in `thermostat@1`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

/// The thermostat traits this crate understands, each field absent when the cloud omitted it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ThermostatTraits {
    /// `ThermostatMode.mode`.
    pub mode: Option<ThermostatMode>,
    /// `ThermostatHvac.status`.
    pub hvac_status: Option<HvacStatus>,
    /// `Temperature.ambientTemperatureCelsius`.
    pub ambient_celsius: Option<f64>,
    /// `Humidity.ambientHumidityPercent`.
    pub humidity_percent: Option<f64>,
    /// `ThermostatTemperatureSetpoint.heatCelsius`.
    pub heat_celsius: Option<f64>,
    /// `ThermostatTemperatureSetpoint.coolCelsius`.
    pub cool_celsius: Option<f64>,
    /// `ThermostatEco.mode`.
    pub eco: Option<EcoMode>,
    /// `Fan.timerMode`.
    pub fan_timer_mode: Option<FanTimerMode>,
}

impl ThermostatTraits {
    /// Returns `true` when no field is known.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Merges a partial trait update over an earlier snapshot: a present update field wins.
#[must_use]
pub fn merge_traits(base: &ThermostatTraits, update: &ThermostatTraits) -> ThermostatTraits {
    ThermostatTraits {
        mode: update.mode.or(base.mode),
        hvac_status: update.hvac_status.or(base.hvac_status),
        ambient_celsius: update.ambient_celsius.or(base.ambient_celsius),
        humidity_percent: update.humidity_percent.or(base.humidity_percent),
        heat_celsius: update.heat_celsius.or(base.heat_celsius),
        cool_celsius: update.cool_celsius.or(base.cool_celsius),
        eco: update.eco.or(base.eco),
        fan_timer_mode: update.fan_timer_mode.or(base.fan_timer_mode),
    }
}

/// When each thermostat trait was last reported, as Unix milliseconds.
/// A cloud event uses its timestamp. A poll or command uses the host send time.
///
/// Pub/Sub does not deliver events in order, so an event is applied field by field, and a field
/// is applied only when the event is at least as new as the last report of that field. A
/// confirmed command marks every field with the moment it was sent: an event from before the
/// command describes the thermostat before it and is not applied.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TraitTimes {
    /// `ThermostatMode.mode`.
    pub mode: Option<i64>,
    /// `ThermostatHvac.status`.
    pub hvac_status: Option<i64>,
    /// `Temperature.ambientTemperatureCelsius`.
    pub ambient_celsius: Option<i64>,
    /// `Humidity.ambientHumidityPercent`.
    pub humidity_percent: Option<i64>,
    /// `ThermostatTemperatureSetpoint.heatCelsius`.
    pub heat_celsius: Option<i64>,
    /// `ThermostatTemperatureSetpoint.coolCelsius`.
    pub cool_celsius: Option<i64>,
    /// `ThermostatEco.mode`.
    pub eco: Option<i64>,
    /// `Fan.timerMode`.
    pub fan_timer_mode: Option<i64>,
}

impl TraitTimes {
    /// Marks every field as known at least as of `at_ms`.
    pub fn hold_from(&mut self, at_ms: i64) {
        for field in self.fields_mut() {
            *field = Some(field.map_or(at_ms, |known| known.max(at_ms)));
        }
    }

    fn fields_mut(&mut self) -> [&mut Option<i64>; 8] {
        [
            &mut self.mode,
            &mut self.hvac_status,
            &mut self.ambient_celsius,
            &mut self.humidity_percent,
            &mut self.heat_celsius,
            &mut self.cool_celsius,
            &mut self.eco,
            &mut self.fan_timer_mode,
        ]
    }
}

/// Merges a partial trait update reported at `at_ms` over an earlier snapshot: a present update
/// field wins only when it is at least as new as that field's last report, and then `times`
/// records it.
#[must_use]
pub fn merge_traits_at(
    base: &ThermostatTraits,
    update: &ThermostatTraits,
    times: &mut TraitTimes,
    at_ms: i64,
) -> ThermostatTraits {
    fn pick<T: Copy>(
        base: Option<T>,
        update: Option<T>,
        time: &mut Option<i64>,
        at: i64,
    ) -> Option<T> {
        match update {
            Some(value) if time.is_none_or(|known| at >= known) => {
                *time = Some(at);
                Some(value)
            }
            _ => base,
        }
    }
    ThermostatTraits {
        mode: pick(base.mode, update.mode, &mut times.mode, at_ms),
        hvac_status: pick(
            base.hvac_status,
            update.hvac_status,
            &mut times.hvac_status,
            at_ms,
        ),
        ambient_celsius: pick(
            base.ambient_celsius,
            update.ambient_celsius,
            &mut times.ambient_celsius,
            at_ms,
        ),
        humidity_percent: pick(
            base.humidity_percent,
            update.humidity_percent,
            &mut times.humidity_percent,
            at_ms,
        ),
        heat_celsius: pick(
            base.heat_celsius,
            update.heat_celsius,
            &mut times.heat_celsius,
            at_ms,
        ),
        cool_celsius: pick(
            base.cool_celsius,
            update.cool_celsius,
            &mut times.cool_celsius,
            at_ms,
        ),
        eco: pick(base.eco, update.eco, &mut times.eco, at_ms),
        fan_timer_mode: pick(
            base.fan_timer_mode,
            update.fan_timer_mode,
            &mut times.fan_timer_mode,
            at_ms,
        ),
    }
}

/// The Unix milliseconds an RFC 3339 timestamp names, for ordering events.
///
/// Accepts what [`valid_timestamp`] accepts; the fractional second is kept to the millisecond
/// and a numeric offset is applied. Returns `None` for anything else.
///
/// ```
/// use wrath_adapter_nest::sdm::timestamp_millis;
///
/// assert_eq!(timestamp_millis("1970-01-01T00:00:01.5Z"), Some(1_500));
/// assert_eq!(timestamp_millis("1970-01-01T01:00:00+01:00"), Some(0));
/// assert!(timestamp_millis("not a time").is_none());
/// ```
#[must_use]
pub fn timestamp_millis(raw: &str) -> Option<i64> {
    let valid = valid_timestamp(raw)?;
    let bytes = valid.as_bytes();
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        std::str::from_utf8(&bytes[range]).ok()?.parse().ok()
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut cursor = 19;
    let mut millis = 0i64;
    if bytes[cursor] == b'.' {
        cursor += 1;
        let mut scale = 100i64;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            millis += i64::from(bytes[cursor] - b'0') * scale;
            scale /= 10;
            cursor += 1;
        }
    }
    let offset_minutes = match bytes[cursor] {
        b'Z' => 0,
        sign => {
            let hours = number(cursor + 1..cursor + 3)?;
            let minutes = number(cursor + 4..cursor + 6)?;
            let magnitude = hours * 60 + minutes;
            if sign == b'-' {
                -magnitude
            } else {
                magnitude
            }
        }
    };
    // Days from the civil date (proleptic Gregorian), after Howard Hinnant's published algorithm.
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted.div_euclid(400);
    let year_of_era = shifted - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86_400 + hour * 3_600 + minute * 60 + second - offset_minutes * 60;
    Some(seconds * 1_000 + millis)
}

/// A validated device resource name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceRef {
    /// Project the resource belongs to.
    pub project_id: String,
    /// Device id within the project.
    pub device_id: String,
    /// The complete resource name, exactly as the cloud wrote it.
    pub resource: String,
}

/// One device from `GET /v1/enterprises/{project}/devices`.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceResource {
    /// Validated resource name.
    pub resource: DeviceRef,
    /// Family the device type maps onto.
    pub kind: DeviceKind,
    /// Custom device name or the first parent room and device type.
    pub display_name: Option<String>,
    /// Parsed traits.
    pub traits: ThermostatTraits,
    /// `Connectivity.status`, when present.
    pub online: Option<bool>,
}

/// A parsed device list plus the number of entries this crate ignored.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeviceList {
    /// Devices this crate projects.
    pub devices: Vec<DeviceResource>,
    /// Entries that were malformed or of an unsupported type.
    pub skipped: usize,
}

/// One `resourceUpdate` from a Pub/Sub SDM event.
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceEvent {
    /// Resource the update belongs to.
    pub resource: DeviceRef,
    /// Top-level event id, when it is a valid UUID.
    pub event_id: Option<String>,
    /// Top-level event timestamp, when it is RFC 3339-shaped.
    pub timestamp: Option<String>,
    /// Partial trait update carried by the message.
    pub traits: ThermostatTraits,
    /// Event traits, by exact trait key, up to [`MAX_EVENT_TRAITS`].
    pub events: Vec<(String, Value)>,
}

/// Returns `true` for a Google project id this adapter is willing to put in a URL.
#[must_use]
pub fn validate_project_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_PROJECT_ID_LEN
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Returns `true` for a single safe path segment (project, subscription, device id).
#[must_use]
pub fn validate_segment(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_DEVICE_ID_LEN
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Parses `enterprises/{project}/devices/{id}` and checks the project matches `expected_project`.
///
/// # Errors
///
/// [`SdmError::InvalidResourceName`] when the shape is wrong or a segment is unsafe, and
/// [`SdmError::UnknownProject`] when the resource belongs to another project.
pub fn parse_resource_name(name: &str, expected_project: &str) -> Result<DeviceRef, SdmError> {
    if name.len() > MAX_RESOURCE_NAME_LEN {
        return Err(SdmError::InvalidResourceName);
    }
    let mut parts = name.split('/');
    if parts.next() != Some("enterprises") {
        return Err(SdmError::InvalidResourceName);
    }
    let project = parts.next().ok_or(SdmError::InvalidResourceName)?;
    if parts.next() != Some("devices") {
        return Err(SdmError::InvalidResourceName);
    }
    let device_id = parts.next().ok_or(SdmError::InvalidResourceName)?;
    if parts.next().is_some() {
        return Err(SdmError::InvalidResourceName);
    }
    if !validate_project_id(project) || !validate_segment(device_id) {
        return Err(SdmError::InvalidIdentifier);
    }
    if project != expected_project {
        return Err(SdmError::UnknownProject);
    }
    Ok(DeviceRef {
        project_id: project.to_string(),
        device_id: device_id.to_string(),
        resource: name.to_string(),
    })
}

/// Parses a device list response.
///
/// Entries that name another project, carry an unsafe id, or have a type this crate does not
/// project are counted in [`DeviceList::skipped`] rather than failing the whole poll: one broken
/// device must not blind the adapter to every other device in the home.
///
/// # Errors
///
/// [`SdmError::BodyTooLarge`], [`SdmError::MalformedJson`], [`SdmError::MissingField`] when
/// `devices` is absent, or [`SdmError::MalformedField`] when it is not an array.
pub fn parse_device_list(body: &[u8], project_id: &str) -> Result<DeviceList, SdmError> {
    if body.len() > MAX_DEVICE_DOCUMENT_BYTES {
        return Err(SdmError::BodyTooLarge);
    }
    let document: Value = serde_json::from_slice(body).map_err(|_| SdmError::MalformedJson)?;
    let devices = document
        .get("devices")
        .ok_or(SdmError::MissingField("devices"))?
        .as_array()
        .ok_or(SdmError::MalformedField("devices"))?;

    let mut list = DeviceList::default();
    for entry in devices {
        match parse_device_value(entry, project_id) {
            Ok(Some(device)) => list.devices.push(device),
            Ok(None) | Err(_) => list.skipped += 1,
        }
    }
    Ok(list)
}

/// Parses one device object, or `None` for a type this crate does not project.
///
/// # Errors
///
/// [`SdmError::MalformedField`], [`SdmError::MissingField`] and the resource-name errors from
/// [`parse_resource_name`].
pub fn parse_device_value(
    value: &Value,
    project_id: &str,
) -> Result<Option<DeviceResource>, SdmError> {
    let object = value
        .as_object()
        .ok_or(SdmError::MalformedField("device"))?;
    let name = object
        .get("name")
        .and_then(Value::as_str)
        .ok_or(SdmError::MissingField("name"))?;
    let resource = parse_resource_name(name, project_id)?;
    let device_type = object
        .get("type")
        .and_then(Value::as_str)
        .ok_or(SdmError::MissingField("type"))?;
    let Some(kind) = DeviceKind::from_sdm_type(device_type) else {
        return Ok(None);
    };
    let traits_value = object.get("traits");
    let traits = traits_value.map(parse_traits).unwrap_or_default();
    let online = traits_value.and_then(parse_connectivity);
    let label = |field: &Value| {
        field
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let display_name =
        label(&value["traits"]["sdm.devices.traits.Info"]["customName"]).or_else(|| {
            let room = label(&value["parentRelations"][0]["displayName"])?;
            let suffix = match device_type {
                DEVICE_TYPE_THERMOSTAT => "Thermostat",
                DEVICE_TYPE_DOORBELL => "Doorbell",
                DEVICE_TYPE_DISPLAY => "Display",
                _ => "Camera",
            };
            Some(format!("{room} {suffix}"))
        });
    Ok(Some(DeviceResource {
        resource,
        kind,
        display_name,
        traits,
        online,
    }))
}

/// Parses the `traits` object of one device or resource update.
#[must_use]
pub fn parse_traits(value: &Value) -> ThermostatTraits {
    let Some(object) = value.as_object() else {
        return ThermostatTraits::default();
    };
    let mut traits = ThermostatTraits::default();

    if let Some(trait_value) = object.get(TRAIT_TEMPERATURE) {
        traits.ambient_celsius = number_in(
            trait_value.get("ambientTemperatureCelsius"),
            MIN_AMBIENT_CELSIUS,
            MAX_AMBIENT_CELSIUS,
        );
    }
    if let Some(trait_value) = object.get(TRAIT_HUMIDITY) {
        traits.humidity_percent = number_in(trait_value.get("ambientHumidityPercent"), 0.0, 100.0);
    }
    if let Some(trait_value) = object.get(TRAIT_THERMOSTAT_MODE) {
        traits.mode = trait_value
            .get("mode")
            .and_then(Value::as_str)
            .and_then(ThermostatMode::from_sdm);
    }
    if let Some(trait_value) = object.get(TRAIT_THERMOSTAT_SETPOINT) {
        traits.heat_celsius = number_in(
            trait_value.get("heatCelsius"),
            MIN_SETPOINT_CELSIUS,
            MAX_SETPOINT_CELSIUS,
        );
        traits.cool_celsius = number_in(
            trait_value.get("coolCelsius"),
            MIN_SETPOINT_CELSIUS,
            MAX_SETPOINT_CELSIUS,
        );
    }
    if let Some(trait_value) = object.get(TRAIT_THERMOSTAT_HVAC) {
        traits.hvac_status = trait_value
            .get("status")
            .and_then(Value::as_str)
            .and_then(HvacStatus::from_sdm);
    }
    if let Some(trait_value) = object.get(TRAIT_THERMOSTAT_ECO) {
        traits.eco = trait_value
            .get("mode")
            .and_then(Value::as_str)
            .and_then(EcoMode::from_sdm);
    }
    if let Some(trait_value) = object.get(TRAIT_FAN) {
        traits.fan_timer_mode = trait_value
            .get("timerMode")
            .and_then(Value::as_str)
            .and_then(FanTimerMode::from_sdm);
    }
    traits
}

/// Reads `Connectivity.status`.
#[must_use]
pub fn parse_connectivity(value: &Value) -> Option<bool> {
    match value.get(TRAIT_CONNECTIVITY)?.get("status")?.as_str()? {
        "ONLINE" => Some(true),
        "OFFLINE" => Some(false),
        _ => None,
    }
}

/// Parses the `traits` object of an `executeCommand` reply, or `None` when the reply carries none.
///
/// Google returns an empty body or `{}` for several commands, and a device document with `traits`
/// for others. Both shapes are accepted; an unrecognised body is treated as "no authoritative
/// traits" so the caller can keep the optimistic state.
#[must_use]
pub fn parse_traits_reply(body: &[u8]) -> Option<ThermostatTraits> {
    if body.is_empty() || body.len() > MAX_DEVICE_DOCUMENT_BYTES {
        return None;
    }
    let value: Value = serde_json::from_slice(body).ok()?;
    let traits = value.get("traits")?;
    if !traits.is_object() {
        return None;
    }
    Some(parse_traits(traits))
}

/// Parses one Pub/Sub event payload into a validated resource event.
///
/// # Errors
///
/// [`SdmError::BodyTooLarge`], [`SdmError::MalformedJson`], [`SdmError::MissingField`] when
/// `resourceUpdate` or its `name` is absent, and the resource-name errors from
/// [`parse_resource_name`].
pub fn parse_event_envelope(body: &[u8], project_id: &str) -> Result<ResourceEvent, SdmError> {
    if body.len() > MAX_DEVICE_DOCUMENT_BYTES {
        return Err(SdmError::BodyTooLarge);
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| SdmError::MalformedJson)?;
    let update = value
        .get("resourceUpdate")
        .ok_or(SdmError::MissingField("resourceUpdate"))?;
    let name = update
        .get("name")
        .and_then(Value::as_str)
        .ok_or(SdmError::MissingField("name"))?;
    let resource = parse_resource_name(name, project_id)?;

    let event_id = value
        .get("eventId")
        .and_then(Value::as_str)
        .and_then(valid_uuid);
    let timestamp = value
        .get("timestamp")
        .and_then(Value::as_str)
        .and_then(valid_timestamp);
    let traits = update.get("traits").map(parse_traits).unwrap_or_default();

    let mut events = Vec::new();
    if let Some(object) = update.get("events").and_then(Value::as_object) {
        for (key, event) in object.iter().take(MAX_EVENT_TRAITS) {
            if key.len() <= MAX_RESOURCE_NAME_LEN {
                events.push((key.clone(), event.clone()));
            }
        }
    }

    Ok(ResourceEvent {
        resource,
        event_id,
        timestamp,
        traits,
        events,
    })
}

/// Returns the value as a finite `f64` inside `min..=max`, or `None`.
#[must_use]
pub fn number_in(value: Option<&Value>, min: f64, max: f64) -> Option<f64> {
    value
        .and_then(Value::as_f64)
        .filter(|number| number.is_finite() && (min..=max).contains(number))
}

/// Validates an RFC 3339-shaped timestamp and returns it unchanged.
///
/// The check is intentionally structural rather than a calendar: it verifies
/// `YYYY-MM-DDTHH:MM:SS`, an optional fractional second, and a `Z` or numeric offset, and bounds
/// the length. Calendar arithmetic belongs to the host's clock, not to this crate.
#[must_use]
pub fn valid_timestamp(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    if bytes.len() < 20 || bytes.len() > 40 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    for index in [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
        if !bytes[index].is_ascii_digit() {
            return None;
        }
    }
    let mut cursor = 19;
    if bytes[cursor] == b'.' {
        cursor += 1;
        let start = cursor;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        if cursor == start || cursor - start > 9 {
            return None;
        }
    }
    if cursor >= bytes.len() {
        return None;
    }
    match bytes[cursor] {
        b'Z' => cursor + 1 == bytes.len(),
        b'+' | b'-' => {
            let rest = &bytes[cursor + 1..];
            rest.len() == 5
                && rest[2] == b':'
                && rest[0].is_ascii_digit()
                && rest[1].is_ascii_digit()
                && rest[3].is_ascii_digit()
                && rest[4].is_ascii_digit()
        }
        _ => false,
    }
    .then(|| raw.to_string())
}

/// Validates a UUID and normalises it to lowercase, or returns `None`.
#[must_use]
pub fn valid_uuid(raw: &str) -> Option<String> {
    if raw.len() != 36 {
        return None;
    }
    let bytes = raw.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        let ok = match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        };
        if !ok {
            return None;
        }
    }
    Some(raw.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resource() -> &'static str {
        "enterprises/example-project/devices/thermo-1"
    }

    #[test]
    fn a_resource_name_must_match_the_configured_project() {
        let parsed = parse_resource_name(resource(), "example-project").expect("valid");
        assert_eq!(parsed.device_id, "thermo-1");
        assert_eq!(
            parse_resource_name(resource(), "other-project"),
            Err(SdmError::UnknownProject)
        );
        assert!(parse_resource_name("enterprises/p/devices/../x", "p").is_err());
        assert!(parse_resource_name("enterprises/p/devices/a/b", "p").is_err());
        assert!(parse_resource_name("enterprises/p/things/a", "p").is_err());
    }

    #[test]
    fn parses_a_thermostat_device() {
        let document = br#"{"devices":[{
            "name":"enterprises/example-project/devices/thermo-1",
            "type":"sdm.devices.types.THERMOSTAT",
            "traits":{
                "sdm.devices.traits.Connectivity":{"status":"ONLINE"},
                "sdm.devices.traits.Temperature":{"ambientTemperatureCelsius":21.5},
                "sdm.devices.traits.Humidity":{"ambientHumidityPercent":44},
                "sdm.devices.traits.ThermostatMode":{"mode":"HEATCOOL"},
                "sdm.devices.traits.ThermostatTemperatureSetpoint":{"heatCelsius":19.0,"coolCelsius":24.5},
                "sdm.devices.traits.ThermostatHvac":{"status":"HEATING"},
                "sdm.devices.traits.ThermostatEco":{"mode":"MANUAL_ECO"},
                "sdm.devices.traits.Fan":{"timerMode":"ON"}
            }
        }]}"#;
        let list = parse_device_list(document, "example-project").expect("valid list");
        assert_eq!(list.skipped, 0);
        let device = &list.devices[0];
        assert_eq!(device.kind, DeviceKind::Thermostat);
        assert_eq!(device.online, Some(true));
        assert_eq!(device.traits.mode, Some(ThermostatMode::HeatCool));
        assert_eq!(device.traits.hvac_status, Some(HvacStatus::Heating));
        assert_eq!(device.traits.heat_celsius, Some(19.0));
        assert_eq!(device.traits.cool_celsius, Some(24.5));
        assert_eq!(device.traits.eco, Some(EcoMode::ManualEco));
    }

    #[test]
    fn unknown_device_types_are_skipped_not_published() {
        let document = br#"{"devices":[
            {"name":"enterprises/example-project/devices/x1","type":"sdm.devices.types.UNKNOWN"},
            {"name":"enterprises/example-project/devices/x2","type":"sdm.devices.types.CAMERA"}
        ]}"#;
        let list = parse_device_list(document, "example-project").expect("valid list");
        assert_eq!(list.devices.len(), 1);
        assert_eq!(list.skipped, 1);
        assert_eq!(list.devices[0].kind, DeviceKind::Camera);
    }

    #[test]
    fn out_of_range_and_non_numeric_values_are_dropped() {
        let traits = parse_traits(&serde_json::json!({
            "sdm.devices.traits.Temperature":{"ambientTemperatureCelsius":9999},
            "sdm.devices.traits.Humidity":{"ambientHumidityPercent":"44"},
            "sdm.devices.traits.ThermostatMode":{"mode":"TURBO"},
            "sdm.devices.traits.ThermostatTemperatureSetpoint":{"heatCelsius":9999.0}
        }));
        assert_eq!(traits, ThermostatTraits::default());
    }

    #[test]
    fn a_trait_update_merges_field_by_field() {
        let base = ThermostatTraits {
            mode: Some(ThermostatMode::Heat),
            ambient_celsius: Some(20.0),
            ..ThermostatTraits::default()
        };
        let update = ThermostatTraits {
            mode: Some(ThermostatMode::Off),
            ..ThermostatTraits::default()
        };
        let merged = merge_traits(&base, &update);
        assert_eq!(merged.mode, Some(ThermostatMode::Off));
        assert_eq!(merged.ambient_celsius, Some(20.0));
    }

    #[test]
    fn timestamps_are_structural_and_bounded() {
        assert!(valid_timestamp("2026-01-02T03:04:05Z").is_some());
        assert!(valid_timestamp("2026-01-02T03:04:05.123456Z").is_some());
        assert!(valid_timestamp("2026-01-02T03:04:05+01:00").is_some());
        assert!(valid_timestamp("2026-01-02 03:04:05Z").is_none());
        assert!(valid_timestamp("yesterday").is_none());
        assert!(valid_timestamp("2026-01-02T03:04:05Z\n").is_none());
    }

    #[test]
    fn uuids_are_normalised_or_rejected() {
        assert_eq!(
            valid_uuid("AAAABBBB-CCCC-DDDD-EEEE-FFFF00001111").as_deref(),
            Some("aaaabbbb-cccc-dddd-eeee-ffff00001111")
        );
        assert!(valid_uuid("not-a-uuid").is_none());
        assert!(valid_uuid("aaaabbbb-cccc-dddd-eeee-ffff0000111g").is_none());
    }

    #[test]
    fn an_event_envelope_requires_resource_update() {
        let payload = serde_json::json!({
            "eventId":"aaaabbbb-cccc-dddd-eeee-ffff00001111",
            "timestamp":"2026-01-02T03:04:05Z",
            "resourceUpdate":{
                "name":"enterprises/example-project/devices/cam-1",
                "events":{
                    "sdm.devices.events.CameraMotion.Motion":{
                        "eventId":"11112222-3333-4444-5555-666677778888"
                    }
                }
            }
        });
        let event = parse_event_envelope(payload.to_string().as_bytes(), "example-project")
            .expect("valid event");
        assert_eq!(event.resource.device_id, "cam-1");
        assert_eq!(event.events.len(), 1);
        assert!(parse_event_envelope(b"{}", "example-project").is_err());
    }
}
