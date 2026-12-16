//! Pure functional Domain-to-Wrath Projection Engine.
//!
//! Translates bidirectionally between Home Assistant wire state snapshots / service calls
//! and normalized Wrath Things, Paths, Facts, and correlated Requests without any I/O.

use serde_json::{json, Map, Value};
use wrath_adapter_sdk::wrath_core::{Path, SchemaName};

use crate::error::BridgeError;
use crate::protocol::{HaDeviceItem, HaRegistryItem, HaStateObject};
use crate::schemas::{
    schema_brightness, schema_cover, schema_humidity, schema_lock, schema_motion, schema_state,
    schema_switch, schema_temperature, schema_thermostat,
};

/// Wire attribute key used by Home Assistant for sensor/binary_sensor classification.
const WIRE_ATTR_CLASS: &str = "device_class";
const WIRE_ATTR_UNIT: &str = "unit_of_measurement";

/// Temperature unit configured on a Home Assistant instance or individual climate Thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TemperatureUnit {
    #[default]
    Celsius,
    Fahrenheit,
    Kelvin,
}

impl TemperatureUnit {
    /// Parses a Home Assistant unit string (`°F`, `F`, `°C`, `C`, `K`).
    pub fn from_ha_str(raw: &str) -> Self {
        Self::parse(raw).unwrap_or_default()
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "°f" | "f" | "fahrenheit" => Some(Self::Fahrenheit),
            "°c" | "c" | "celsius" => Some(Self::Celsius),
            "k" | "kelvin" => Some(Self::Kelvin),
            _ => None,
        }
    }

    /// Returns the canonical Home Assistant unit symbol.
    pub fn as_ha_str(self) -> &'static str {
        match self {
            Self::Celsius => "°C",
            Self::Fahrenheit => "°F",
            Self::Kelvin => "K",
        }
    }

    /// Returns the clean short unit code (`"C"`, `"F"`, or `"K"`) for UI display.
    pub fn as_short_code(self) -> &'static str {
        match self {
            Self::Celsius => "C",
            Self::Fahrenheit => "F",
            Self::Kelvin => "K",
        }
    }
}

/// Supported Home Assistant domains projected into native Wrath Things and Schemas.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HaDomain {
    Light,
    Switch,
    Fan,
    Sensor,
    BinarySensor,
    Climate,
    Lock,
    Cover,
    MediaPlayer,
    Person,
    Vacuum,
    Other(String),
}

impl HaDomain {
    /// Parses a Home Assistant domain prefix (e.g. `"light"`, `"lock"`).
    pub fn parse(raw: &str) -> Self {
        match raw {
            "light" => Self::Light,
            "fan" => Self::Fan,
            "switch" => Self::Switch,
            "sensor" => Self::Sensor,
            "binary_sensor" => Self::BinarySensor,
            "climate" => Self::Climate,
            "lock" => Self::Lock,
            "cover" => Self::Cover,
            "media_player" => Self::MediaPlayer,
            "person" => Self::Person,
            "vacuum" => Self::Vacuum,
            other => Self::Other(other.to_string()),
        }
    }

    /// Returns the wire domain string.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Light => "light",
            Self::Fan => "fan",
            Self::Switch => "switch",
            Self::Sensor => "sensor",
            Self::BinarySensor => "binary_sensor",
            Self::Climate => "climate",
            Self::Lock => "lock",
            Self::Cover => "cover",
            Self::MediaPlayer => "media_player",
            Self::Person => "person",
            Self::Vacuum => "vacuum",
            Self::Other(s) => s.as_str(),
        }
    }
}

/// One projected Wrath Fact (`schema` + normalized JSON `payload`) produced from an HA state.
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedFact {
    pub schema: SchemaName,
    pub payload: Value,
}

/// Outbound Home Assistant `call_service` invocation produced from a Wrath `Request` Event.
#[derive(Debug, Clone, PartialEq)]
pub struct HaServiceCall {
    pub domain: String,
    pub service: String,
    pub target_ha_id: String,
    pub service_data: Option<Value>,
}

/// Returns `true` when an HA domain is a primary controllable household device that should
/// still be bridged even if it has not yet been assigned to an HA area.
pub fn is_controllable_domain(domain: &str) -> bool {
    matches!(
        domain.trim().to_ascii_lowercase().as_str(),
        "light" | "switch" | "cover" | "lock" | "climate" | "fan" | "media_player"
    )
}

/// Returns `true` when an HA domain is a room-relevant physical or sensor domain that should
/// be bridged when assigned to a real (non-unassigned) HA area.
pub fn is_room_relevant_domain(domain: &str) -> bool {
    is_controllable_domain(domain)
        || matches!(
            domain.trim().to_ascii_lowercase().as_str(),
            "remote" | "vacuum" | "valve" | "humidifier" | "sensor" | "binary_sensor"
        )
}

/// Pure source-level filter deciding whether a Home Assistant entity should be mounted as a
/// Wrath Thing.
///
/// By default (`include_diagnostics = false`, `include_meta_domains = false`):
/// 1. Skips entities marked `hidden_by` or categorized `"diagnostic"` / `"config"` in HA's
///    entity registry.
/// 2. Skips HA internal/meta domains (`automation`, `script`, `scene`, `update`, `tts`, `stt`,
///    `todo`, `zone`, `sun`, `backup`, `hassio`, `conversation`, `persistent_notification`,
///    `number`, `select`, `event`, `weather`, `person`, `device_tracker`, `button`, etc.).
/// 3. Keeps primary controllable domains (`light`, `switch`, `cover`, `lock`, `climate`, `fan`,
///    `media_player`) even if unassigned, and keeps room-relevant domains (`remote`, `vacuum`,
///    `valve`, `humidifier`, `sensor`, `binary_sensor`) only when assigned to a real HA area.
pub fn should_bridge_entity(
    domain_raw: &str,
    registry: Option<&HaRegistryItem>,
    area_name: Option<&str>,
    include_diagnostics: bool,
    include_meta_domains: bool,
) -> bool {
    if !include_diagnostics {
        if let Some(reg) = registry {
            if reg.is_hidden() || reg.is_diagnostic_or_config() {
                return false;
            }
        }
    }

    if include_meta_domains {
        return true;
    }

    let has_real_area = area_name
        .and_then(slugify_friendly_name)
        .is_some_and(|slug| slug != "unassigned");

    if is_controllable_domain(domain_raw) {
        return true;
    }

    has_real_area && is_room_relevant_domain(domain_raw)
}

/// Computes a stable identity key used to pin a Home Assistant object to an immutable `ThingId`.
///
/// Prefers the remote registry `unique_id` (scoped by platform or domain so distinct domains
/// never collide) so renaming the remote wire ID or moving it across areas preserves the
/// exact same Wrath `ThingId`. Falls back to the wire identifier when no `unique_id` exists.
pub fn stable_ha_key(ha_id: &str, registry: Option<&HaRegistryItem>) -> String {
    if let Some(reg) = registry {
        if let Some(uid) = reg.unique_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let scope = reg
                .platform
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| ha_id.split_once('.').map(|(d, _)| d))
                .unwrap_or("ha");
            return format!("uid:{scope}:{uid}");
        }
    }
    format!("id:{ha_id}")
}

/// Sanitizes an arbitrary area or object string into a valid Wrath `Path` segment.
///
/// Allowed characters in `wrath_adapter_sdk::wrath_core::Path`: ASCII alphanumeric plus `.`, `_`, `-`.
pub fn sanitize_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_was_sep = false;

    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || matches!(lower, '.' | '_' | '-') {
            out.push(lower);
            last_was_sep = false;
        } else if !last_was_sep {
            out.push('_');
            last_was_sep = true;
        }
    }

    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "unknown".to_string()
    } else {
        trimmed
    }
}

/// Slugifies a human-friendly Home Assistant name (area name, `friendly_name`, registry
/// `name`/`original_name`, or device `name_by_user`) into a clean snake_case Wrath `Path` segment.
///
/// Strips apostrophes (`'` / `’`), lowercases ASCII alphanumerics, collapses all other
/// punctuation/whitespace runs into a single `_`, and trims leading/trailing `_`.
/// Returns `None` when no ASCII alphanumeric characters remain.
pub fn slugify_friendly_name(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut last_was_sep = false;

    for ch in raw.trim().chars() {
        if matches!(ch, '\'' | '\u{2019}') {
            continue;
        }
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            last_was_sep = false;
        } else if !last_was_sep && !out.is_empty() {
            out.push('_');
            last_was_sep = true;
        }
    }

    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        None
    } else {
        Some(trimmed)
    }
}

/// Resolves the human-friendly leaf `Path` segment for a Home Assistant entity.
///
/// Priority order:
/// 1. `state.attributes.friendly_name`
/// 2. Entity registry `name`
/// 3. Entity registry `original_name`
/// 4. Device registry `name_by_user`
/// 5. Sanitized raw `entity_id` fallback (e.g. `switch.coffee_maker`)
pub fn resolve_leaf_segment(
    state: &HaStateObject,
    registry: Option<&HaRegistryItem>,
    device: Option<&HaDeviceItem>,
) -> String {
    state
        .attr_str("friendly_name")
        .and_then(slugify_friendly_name)
        .or_else(|| {
            registry
                .and_then(|r| r.name.as_deref())
                .and_then(slugify_friendly_name)
        })
        .or_else(|| {
            registry
                .and_then(|r| r.original_name.as_deref())
                .and_then(slugify_friendly_name)
        })
        .or_else(|| {
            device
                .and_then(|d| d.name_by_user.as_deref())
                .and_then(slugify_friendly_name)
        })
        .unwrap_or_else(|| sanitize_path_segment(&state.ha_id))
}

/// Builds the normalized Wrath [`Path`] under `<prefix>/<area>/<leaf>`, e.g.
/// `/ha/kitchen/ceiling_light` or `/ha/unassigned/sensor.outdoor_temp`.
pub fn build_thing_path_with_leaf(
    prefix: &Path,
    area_name_or_id: Option<&str>,
    leaf_segment: &str,
) -> Result<Path, BridgeError> {
    let area_seg = area_name_or_id
        .and_then(slugify_friendly_name)
        .unwrap_or_else(|| "unassigned".to_string());
    let obj_seg = sanitize_path_segment(leaf_segment);

    let full = if prefix.as_str() == "/" {
        format!("/{area_seg}/{obj_seg}")
    } else {
        format!("{}/{area_seg}/{obj_seg}", prefix.as_str())
    };
    Path::new(full).map_err(BridgeError::from)
}

/// Builds the normalized Wrath [`Path`] under `<prefix>/<area>/<object>`, e.g.
/// `/ha/kitchen/light.ceiling` or `/ha/unassigned/sensor.outdoor_temp`.
pub fn build_thing_path(
    prefix: &Path,
    area_name_or_id: Option<&str>,
    ha_id: &str,
) -> Result<Path, BridgeError> {
    build_thing_path_with_leaf(prefix, area_name_or_id, ha_id)
}

/// Converts a temperature reading in `unit` (`°F`, `F`, `K`, `°C`, `C`) into Celsius.
pub fn normalize_temperature_celsius(value: f64, unit: Option<&str>) -> f64 {
    let celsius = match unit.map(TemperatureUnit::from_ha_str).unwrap_or_default() {
        TemperatureUnit::Fahrenheit => (value - 32.0) * 5.0 / 9.0,
        TemperatureUnit::Kelvin => value - 273.15,
        TemperatureUnit::Celsius => value,
    };
    // Round to 4 decimal places for clean deterministic JSON representation.
    (celsius * 10_000.0).round() / 10_000.0
}

/// Converts a normalized Wrath Celsius setpoint back into the target Home Assistant
/// [`TemperatureUnit`] (`°F`, `K`, or `°C`) for outbound `climate.set_temperature` calls.
pub fn celsius_to_ha_unit(celsius: f64, unit: TemperatureUnit) -> f64 {
    let converted = match unit {
        TemperatureUnit::Celsius => celsius,
        TemperatureUnit::Fahrenheit => celsius * 9.0 / 5.0 + 32.0,
        TemperatureUnit::Kelvin => celsius + 273.15,
    };
    (converted * 100.0).round() / 100.0
}

/// Extracts an explicit per-Thing [`TemperatureUnit`] from a Home Assistant state's attributes.
pub fn detect_state_temperature_unit(state: &HaStateObject) -> Option<TemperatureUnit> {
    state
        .attr_str("temperature_unit")
        .or_else(|| state.attr_str(WIRE_ATTR_UNIT))
        .and_then(TemperatureUnit::parse)
}

/// Returns `true` when a Home Assistant `light.*` entity supports dimming/brightness.
///
/// Checks:
/// 1. Presence of a finite numeric `brightness` attribute, OR
/// 2. `supported_color_modes` containing any brightness-capable mode (`brightness`,
///    `color_temp`, `hs`, `xy`, `rgb`, `rgbw`, `rgbww`, `white`), OR
/// 3. When `supported_color_modes` is absent, a brightness-capable `color_mode`.
///
/// On/off-only lights (`supported_color_modes: ["onoff"]` or absent without `brightness`)
/// return `false` so they advertise only `switch@1` and render as clean switches.
pub fn light_supports_brightness(state: &HaStateObject) -> bool {
    if state.attr_f64("brightness").is_some_and(f64::is_finite) {
        return true;
    }
    if let Some(modes) = state
        .attributes
        .get("supported_color_modes")
        .and_then(Value::as_array)
    {
        return modes
            .iter()
            .filter_map(Value::as_str)
            .any(is_brightness_color_mode);
    }
    if let Some(mode) = state.attr_str("color_mode") {
        return is_brightness_color_mode(mode);
    }
    false
}

fn is_brightness_color_mode(mode: &str) -> bool {
    matches!(
        mode.trim().to_ascii_lowercase().as_str(),
        "brightness" | "color_temp" | "hs" | "xy" | "rgb" | "rgbw" | "rgbww" | "white"
    )
}

/// Returns `(schemas_emitted, schemas_accepted)` advertised by a bridged Thing for `state`.
///
/// Security invariant: bridged `lock` and `cover` Things accept ONLY their `SafetyClass::Critical`
/// schema (`lock@1` / `cover@1`) and NEVER `state@1` so callers cannot bypass critical Grant
/// enforcement via generic schemas.
pub fn schemas_for_state(state: &HaStateObject) -> (Vec<SchemaName>, Vec<SchemaName>) {
    let domain = HaDomain::parse(state.domain().unwrap_or("unknown"));
    match domain {
        HaDomain::Light => {
            if light_supports_brightness(state) {
                (
                    vec![schema_switch(), schema_brightness(), schema_state()],
                    vec![schema_switch(), schema_brightness(), schema_state()],
                )
            } else {
                (
                    vec![schema_switch(), schema_state()],
                    vec![schema_switch(), schema_state()],
                )
            }
        }
        HaDomain::Fan => (
            vec![
                wrath_adapter_sdk::schemas::fan(),
                schema_switch(),
                schema_state(),
            ],
            vec![wrath_adapter_sdk::schemas::fan(), schema_switch()],
        ),
        HaDomain::Switch => (
            vec![schema_switch(), schema_state()],
            vec![schema_switch(), schema_state()],
        ),
        HaDomain::Sensor => {
            let mut emitted = Vec::new();
            if is_temperature_sensor(state) {
                emitted.push(schema_temperature());
            } else if is_humidity_sensor(state) {
                emitted.push(schema_humidity());
            }
            emitted.push(schema_state());
            (emitted, Vec::new())
        }
        HaDomain::BinarySensor => {
            let mut emitted = Vec::new();
            if is_motion_binary_sensor(state) {
                emitted.push(schema_motion());
            }
            emitted.push(schema_state());
            (emitted, Vec::new())
        }
        HaDomain::Climate => (
            vec![schema_thermostat(), schema_temperature(), schema_state()],
            vec![schema_thermostat(), schema_state()],
        ),
        HaDomain::Lock => (
            vec![schema_lock(), schema_state()],
            // Intentionally ONLY lock@1 (SafetyClass::Critical) for actuation.
            vec![schema_lock()],
        ),
        HaDomain::Cover => (
            vec![schema_cover(), schema_state()],
            // Intentionally ONLY cover@1 (SafetyClass::Critical) for actuation.
            vec![schema_cover()],
        ),
        HaDomain::MediaPlayer => (
            vec![schema_switch(), schema_state()],
            vec![schema_switch(), schema_state()],
        ),
        HaDomain::Person => (vec![schema_state()], Vec::new()),
        HaDomain::Vacuum => (
            vec![schema_switch(), schema_state()],
            vec![schema_switch(), schema_state()],
        ),
        HaDomain::Other(_) => (vec![schema_state()], Vec::new()),
    }
}

/// Pure functional inbound translator using default Celsius climate fallback and local trust.
pub fn project_ha_state(state: &HaStateObject) -> Vec<ProjectedFact> {
    project_ha_state_with_context(state, TemperatureUnit::Celsius, false)
}

/// Pure functional inbound translator: projects a Home Assistant state snapshot into
/// one or more normalized Wrath Fact payloads using `instance_temp_unit` as the fallback
/// temperature unit and tagging `source_trust` when sourced from an internet host.
pub fn project_ha_state_with_context(
    state: &HaStateObject,
    instance_temp_unit: TemperatureUnit,
    external_untrusted: bool,
) -> Vec<ProjectedFact> {
    let domain_str = state.domain().unwrap_or("unknown");
    let domain = HaDomain::parse(domain_str);
    let mut facts = Vec::new();

    match domain {
        HaDomain::Light => {
            let is_on = state.state.eq_ignore_ascii_case("on");
            facts.push(ProjectedFact {
                schema: schema_switch(),
                payload: json!({ "on": is_on }),
            });
            if light_supports_brightness(state) {
                if let Some(raw_brightness) = state.attr_f64("brightness").filter(|v| v.is_finite())
                {
                    let level =
                        ((raw_brightness / 255.0).clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0;
                    facts.push(ProjectedFact {
                        schema: schema_brightness(),
                        payload: json!({ "level": level }),
                    });
                } else if is_on {
                    facts.push(ProjectedFact {
                        schema: schema_brightness(),
                        payload: json!({ "level": 1.0 }),
                    });
                } else {
                    facts.push(ProjectedFact {
                        schema: schema_brightness(),
                        payload: json!({ "level": 0.0 }),
                    });
                }
            }
        }
        HaDomain::Fan => {
            let on = state.state.eq_ignore_ascii_case("on");
            let mut fan = json!({"on":on});
            if let Some(speed) = state
                .attr_f64("percentage")
                .filter(|p| (0.0..=100.0).contains(p))
            {
                fan["speed"] = json!(speed);
            }
            facts.push(ProjectedFact {
                schema: wrath_adapter_sdk::schemas::fan(),
                payload: fan,
            });
            facts.push(ProjectedFact {
                schema: schema_switch(),
                payload: json!({"on":on}),
            });
        }
        HaDomain::Switch => {
            let is_on = state.state.eq_ignore_ascii_case("on");
            facts.push(ProjectedFact {
                schema: schema_switch(),
                payload: json!({ "on": is_on }),
            });
        }
        HaDomain::Sensor => {
            if let Ok(numeric) = state.state.trim().parse::<f64>() {
                if numeric.is_finite() {
                    if is_temperature_sensor(state) {
                        let unit_str = state
                            .attr_str(WIRE_ATTR_UNIT)
                            .unwrap_or_else(|| instance_temp_unit.as_ha_str());
                        let effective_unit = TemperatureUnit::from_ha_str(unit_str);
                        let celsius = normalize_temperature_celsius(numeric, Some(unit_str));
                        facts.push(ProjectedFact {
                            schema: schema_temperature(),
                            payload: json!({
                                "celsius": celsius,
                                "raw_value": numeric,
                                "unit": effective_unit.as_short_code(),
                            }),
                        });
                    } else if is_humidity_sensor(state) {
                        facts.push(ProjectedFact {
                            schema: schema_humidity(),
                            payload: json!({
                                "percent": numeric.clamp(0.0, 100.0),
                            }),
                        });
                    }
                }
            }
        }
        HaDomain::BinarySensor => {
            if is_motion_binary_sensor(state) {
                let detected = state.state.eq_ignore_ascii_case("on");
                facts.push(ProjectedFact {
                    schema: schema_motion(),
                    payload: json!({ "detected": detected }),
                });
            }
        }
        HaDomain::Climate => {
            let effective_unit = detect_state_temperature_unit(state).unwrap_or(instance_temp_unit);
            let unit_str = effective_unit.as_ha_str();
            let unit_code = effective_unit.as_short_code();
            let state_lower = state.state.trim().to_ascii_lowercase();
            let unavailable = matches!(state_lower.as_str(), "unavailable" | "unknown");
            let min_temp = state.attr_f64("min_temp").filter(|v| v.is_finite());
            let max_temp = state.attr_f64("max_temp").filter(|v| v.is_finite());

            let mut obj = Map::new();
            obj.insert("mode".to_string(), json!(state.state));
            obj.insert("unit".to_string(), json!(unit_code));

            if !unavailable {
                for (wire, field) in [
                    ("target_temp_low", "heat_setpoint_celsius"),
                    ("target_temp_high", "cool_setpoint_celsius"),
                ] {
                    if let Some(value) = state.attr_f64(wire) {
                        obj.insert(
                            field.into(),
                            json!(normalize_temperature_celsius(value, Some(unit_str))),
                        );
                    }
                }
                let mut target_present = false;
                if let Some(target) = state.attr_f64("temperature").filter(|v| v.is_finite()) {
                    let is_unset_zero = target == 0.0
                        && (min_temp.is_some_and(|min| target < min)
                            || max_temp.is_some_and(|max| target > max));
                    if !is_unset_zero {
                        target_present = true;
                        obj.insert(
                            "target_celsius".to_string(),
                            json!(normalize_temperature_celsius(target, Some(unit_str))),
                        );
                    }
                }
                if let Some(current) =
                    state.attr_f64("current_temperature").filter(|v| v.is_finite())
                {
                    let is_unset_zero_f = current == 0.0
                        && effective_unit == TemperatureUnit::Fahrenheit
                        && (state_lower == "off" || !target_present);
                    if !is_unset_zero_f {
                        let current_c = normalize_temperature_celsius(current, Some(unit_str));
                        obj.insert("current_celsius".to_string(), json!(current_c));
                        facts.push(ProjectedFact {
                            schema: schema_temperature(),
                            payload: json!({
                                "celsius": current_c,
                                "raw_value": current,
                                "unit": unit_code,
                            }),
                        });
                    }
                }
            }
            if let Some(action) = state.attr_str("hvac_action") {
                obj.insert("hvac_action".to_string(), json!(action));
            }
            facts.push(ProjectedFact {
                schema: schema_thermostat(),
                payload: Value::Object(obj),
            });
        }
        HaDomain::Lock => {
            let locked = state.state.eq_ignore_ascii_case("locked");
            facts.push(ProjectedFact {
                schema: schema_lock(),
                payload: json!({
                    "locked": locked,
                    "state": state.state,
                }),
            });
        }
        HaDomain::Cover => {
            let cover_state = state.state.trim().to_ascii_lowercase();
            let position = if let Some(raw_pos) =
                state.attr_f64("current_position").filter(|v| v.is_finite())
            {
                Some(((raw_pos / 100.0).clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0)
            } else {
                match cover_state.as_str() {
                    "closed" => Some(0.0),
                    "open" => Some(1.0),
                    // Never fabricate a midpoint position on SafetyClass::Critical barriers
                    // when HA omits `current_position` during transitional/unknown states.
                    _ => None,
                }
            };
            let tilt = state
                .attr_f64("current_tilt_position")
                .filter(|v| v.is_finite())
                .map(|raw_tilt| ((raw_tilt / 100.0).clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0);

            let mut obj = Map::new();
            obj.insert("state".to_string(), json!(cover_state));
            if let Some(pos) = position {
                obj.insert("position".to_string(), json!(pos));
            }
            if let Some(t) = tilt {
                obj.insert("tilt".to_string(), json!(t));
            }
            facts.push(ProjectedFact {
                schema: schema_cover(),
                payload: Value::Object(obj),
            });
        }
        HaDomain::MediaPlayer => {
            let is_on = !matches!(
                state.state.to_ascii_lowercase().as_str(),
                "off" | "standby" | "unavailable" | "unknown"
            );
            facts.push(ProjectedFact {
                schema: schema_switch(),
                payload: json!({ "on": is_on }),
            });
        }
        HaDomain::Vacuum => {
            let is_cleaning = state.state.eq_ignore_ascii_case("cleaning");
            facts.push(ProjectedFact {
                schema: schema_switch(),
                payload: json!({ "on": is_cleaning }),
            });
        }
        HaDomain::Person | HaDomain::Other(_) => {}
    }

    // Always emit normalized `state@1` preserving domain, state string, attributes, and trust tag.
    let source_trust = if external_untrusted {
        "external_untrusted"
    } else {
        "local_lan"
    };
    let sanitized_attrs = strip_sensitive_fields(&Value::Object(state.attributes.clone()));
    facts.push(ProjectedFact {
        schema: schema_state(),
        payload: json!({
            "state": state.state,
            "domain": domain_str,
            "attributes": sanitized_attrs,
            "source_trust": source_trust,
        }),
    });

    facts
}

/// Pure functional outbound translator using Celsius as the remote climate unit.
pub fn translate_request_to_service(
    ha_id: &str,
    domain: &HaDomain,
    schema: &SchemaName,
    payload: &Value,
) -> Result<HaServiceCall, BridgeError> {
    translate_request_to_service_with_unit(ha_id, domain, schema, payload, TemperatureUnit::Celsius)
}

/// Pure functional outbound translator: maps a Wrath `Request` `(ha_id, domain, schema, payload)`
/// into a concrete Home Assistant `call_service` invocation, converting Celsius climate setpoints
/// into `target_temp_unit` (Fahrenheit / Kelvin / Celsius) when required by the HA instance.
pub fn translate_request_to_service_with_unit(
    ha_id: &str,
    domain: &HaDomain,
    schema: &SchemaName,
    payload: &Value,
    target_temp_unit: TemperatureUnit,
) -> Result<HaServiceCall, BridgeError> {
    let target = ha_id.to_string();

    match domain {
        HaDomain::Light => {
            if *schema == schema_switch() {
                let on = required_bool(payload, "on")?;
                Ok(HaServiceCall {
                    domain: "light".to_string(),
                    service: if on { "turn_on" } else { "turn_off" }.to_string(),
                    target_ha_id: target,
                    service_data: None,
                })
            } else if *schema == schema_brightness() {
                let level = extract_brightness_level(payload)?;
                if level <= 0.0 {
                    Ok(HaServiceCall {
                        domain: "light".to_string(),
                        service: "turn_off".to_string(),
                        target_ha_id: target,
                        service_data: None,
                    })
                } else {
                    let raw = (level.clamp(0.0, 1.0) * 255.0).round() as u8;
                    Ok(HaServiceCall {
                        domain: "light".to_string(),
                        service: "turn_on".to_string(),
                        target_ha_id: target,
                        service_data: Some(json!({ "brightness": raw })),
                    })
                }
            } else if *schema == schema_state() {
                let desired = required_str(payload, "state")?.to_ascii_lowercase();
                let service = match desired.as_str() {
                    "on" => "turn_on",
                    "off" => "turn_off",
                    "toggle" => "toggle",
                    other => {
                        return Err(BridgeError::UnsupportedProjection(format!(
                            "unsupported light state '{other}'"
                        )));
                    }
                };
                Ok(HaServiceCall {
                    domain: "light".to_string(),
                    service: service.to_string(),
                    target_ha_id: target,
                    service_data: None,
                })
            } else {
                Err(BridgeError::UnsupportedProjection(format!(
                    "light does not accept schema '{schema}'"
                )))
            }
        }
        HaDomain::Fan => {
            let (service, service_data) = if *schema == schema_switch() {
                (
                    if required_bool(payload, "on")? {
                        "turn_on"
                    } else {
                        "turn_off"
                    },
                    None,
                )
            } else if *schema == wrath_adapter_sdk::schemas::fan() {
                let on = payload
                    .get("on")
                    .map(|_| required_bool(payload, "on"))
                    .transpose()?;
                let speed = payload
                    .get("speed")
                    .map(|v| {
                        v.as_f64()
                            .filter(|s| (0.0..=100.0).contains(s))
                            .map(|s| s.round() as u8)
                            .ok_or_else(|| {
                                BridgeError::UnsupportedProjection(
                                    "fan speed must be 0 to 100".into(),
                                )
                            })
                    })
                    .transpose()?;
                match (on, speed) {
                    (Some(false), _) | (_, Some(0)) => ("turn_off", None),
                    (Some(true), speed) => ("turn_on", speed.map(|p| json!({"percentage":p}))),
                    (None, Some(p)) => ("set_percentage", Some(json!({"percentage":p}))),
                    _ => {
                        return Err(BridgeError::UnsupportedProjection(
                            "fan needs on or speed".into(),
                        ))
                    }
                }
            } else {
                return Err(BridgeError::UnsupportedProjection(
                    "fan accepts fan@1 or switch@1".into(),
                ));
            };
            Ok(HaServiceCall {
                domain: "fan".into(),
                service: service.into(),
                target_ha_id: target,
                service_data,
            })
        }
        HaDomain::Switch => {
            if *schema == schema_switch() {
                let on = required_bool(payload, "on")?;
                Ok(HaServiceCall {
                    domain: "switch".to_string(),
                    service: if on { "turn_on" } else { "turn_off" }.to_string(),
                    target_ha_id: target,
                    service_data: None,
                })
            } else if *schema == schema_state() {
                let desired = required_str(payload, "state")?.to_ascii_lowercase();
                let service = match desired.as_str() {
                    "on" => "turn_on",
                    "off" => "turn_off",
                    "toggle" => "toggle",
                    other => {
                        return Err(BridgeError::UnsupportedProjection(format!(
                            "unsupported switch state '{other}'"
                        )));
                    }
                };
                Ok(HaServiceCall {
                    domain: "switch".to_string(),
                    service: service.to_string(),
                    target_ha_id: target,
                    service_data: None,
                })
            } else {
                Err(BridgeError::UnsupportedProjection(format!(
                    "switch does not accept schema '{schema}'"
                )))
            }
        }
        HaDomain::Lock => {
            if *schema != schema_lock() {
                return Err(BridgeError::UnsupportedProjection(format!(
                    "lock accepts only 'lock@1' (SafetyClass::Critical), got '{schema}'"
                )));
            }
            let locked = if let Some(b) = payload.get("locked").and_then(Value::as_bool) {
                b
            } else if let Some(action) = payload.get("action").and_then(Value::as_str) {
                match action.to_ascii_lowercase().as_str() {
                    "lock" => true,
                    "unlock" => false,
                    other => {
                        return Err(BridgeError::UnsupportedProjection(format!(
                            "unsupported lock action '{other}'"
                        )));
                    }
                }
            } else {
                return Err(BridgeError::UnsupportedProjection(
                    "lock@1 request requires boolean 'locked' or string 'action'".to_string(),
                ));
            };

            let service_data = payload
                .get("code")
                .or_else(|| payload.get("pin"))
                .and_then(Value::as_str)
                .map(|code| json!({ "code": code }));

            Ok(HaServiceCall {
                domain: "lock".to_string(),
                service: if locked { "lock" } else { "unlock" }.to_string(),
                target_ha_id: target,
                service_data,
            })
        }
        HaDomain::Climate => {
            if *schema == schema_thermostat() {
                let desired: wrath_adapter_sdk::ThermostatState =
                    serde_json::from_value(payload.clone())?;
                let mut data = Map::new();
                for (wire, celsius) in [
                    ("temperature", desired.target_celsius),
                    ("target_temp_low", desired.heat_setpoint_celsius),
                    ("target_temp_high", desired.cool_setpoint_celsius),
                ] {
                    if let Some(c) = celsius {
                        data.insert(wire.into(), json!(celsius_to_ha_unit(c, target_temp_unit)));
                    }
                }
                if let Some(raw) = payload.get("temperature").and_then(Value::as_f64) {
                    data.entry("temperature").or_insert(json!(raw));
                }
                if data.contains_key("temperature") && data.len() > 1 {
                    return Err(BridgeError::UnsupportedProjection(
                        "choose a single target or a low/high range".into(),
                    ));
                }
                let service = if data.is_empty() {
                    "set_hvac_mode"
                } else {
                    "set_temperature"
                };
                if let Some(mode) = desired.mode {
                    data.insert("hvac_mode".into(), json!(mode));
                }
                if data.is_empty() {
                    return Err(BridgeError::UnsupportedProjection(
                        "thermostat needs a mode or setpoint".into(),
                    ));
                }
                Ok(HaServiceCall {
                    domain: "climate".into(),
                    service: service.into(),
                    target_ha_id: target,
                    service_data: Some(Value::Object(data)),
                })
            } else if *schema == schema_state() {
                let mode = required_str(payload, "state")?;
                Ok(HaServiceCall {
                    domain: "climate".to_string(),
                    service: "set_hvac_mode".to_string(),
                    target_ha_id: target,
                    service_data: Some(json!({ "hvac_mode": mode })),
                })
            } else {
                Err(BridgeError::UnsupportedProjection(format!(
                    "climate does not accept schema '{schema}'"
                )))
            }
        }
        HaDomain::Cover => {
            if *schema != schema_cover() {
                return Err(BridgeError::UnsupportedProjection(format!(
                    "cover accepts only 'cover@1' (SafetyClass::Critical), got '{schema}'"
                )));
            }
            if let Some(tilt) = payload.get("tilt") {
                if payload.get("position").is_some() || payload.get("action").is_some() {
                    return Err(BridgeError::UnsupportedProjection(
                        "tilt requires a separate service call".into(),
                    ));
                }
                let fraction = tilt
                    .as_f64()
                    .filter(|v| (0.0..=1.0).contains(v))
                    .ok_or_else(|| {
                        BridgeError::UnsupportedProjection("tilt must be in 0..=1".into())
                    })?;
                return Ok(HaServiceCall {
                    domain: "cover".into(),
                    service: "set_cover_tilt_position".into(),
                    target_ha_id: target,
                    service_data: Some(json!({"tilt_position":(fraction*100.0).round() as u8})),
                });
            }
            let pos = if let Some(val) = payload.get("position") {
                let Some(raw) = val.as_f64() else {
                    return Err(BridgeError::UnsupportedProjection(
                        "cover@1 'position' must be a number in 0.0..=1.0".to_string(),
                    ));
                };
                if !raw.is_finite() || !(0.0..=1.0).contains(&raw) {
                    return Err(BridgeError::UnsupportedProjection(format!(
                        "cover@1 'position' must be a finite number in 0.0..=1.0, got {raw}"
                    )));
                }
                Some(raw)
            } else {
                None
            };

            let action_str = payload.get("action").and_then(Value::as_str);

            let normalized_action = if let Some(raw_action) = action_str {
                let verb = match raw_action.trim().to_ascii_lowercase().as_str() {
                    "open" => "open",
                    "close" => "close",
                    "stop" => "stop",
                    other => {
                        return Err(BridgeError::UnsupportedProjection(format!(
                            "unsupported cover action '{other}'; expected open, close, or stop"
                        )));
                    }
                };
                Some(verb)
            } else {
                None
            };

            if normalized_action == Some("stop") {
                return Ok(HaServiceCall {
                    domain: "cover".to_string(),
                    service: "stop_cover".to_string(),
                    target_ha_id: target,
                    service_data: None,
                });
            }

            // On a SafetyClass::Critical barrier, never allow `position` to silently override
            // an explicit `open`/`close` action (e.g. `{"action": "close", "position": 0.5}`
            // could otherwise move a closed door open).
            if let (Some(verb), Some(p)) = (normalized_action, pos) {
                return Err(BridgeError::UnsupportedProjection(format!(
                    "ambiguous cover@1 command: specify either action '{verb}' or position {p}, not both"
                )));
            }

            if let Some(p) = pos {
                let ha_pos = (p * 100.0).round() as u64;
                if ha_pos == 0 {
                    return Ok(HaServiceCall {
                        domain: "cover".to_string(),
                        service: "close_cover".to_string(),
                        target_ha_id: target,
                        service_data: None,
                    });
                }
                if ha_pos >= 100 {
                    return Ok(HaServiceCall {
                        domain: "cover".to_string(),
                        service: "open_cover".to_string(),
                        target_ha_id: target,
                        service_data: None,
                    });
                }
                return Ok(HaServiceCall {
                    domain: "cover".to_string(),
                    service: "set_cover_position".to_string(),
                    target_ha_id: target,
                    service_data: Some(json!({ "position": ha_pos })),
                });
            }

            match normalized_action {
                Some("open") => Ok(HaServiceCall {
                    domain: "cover".to_string(),
                    service: "open_cover".to_string(),
                    target_ha_id: target,
                    service_data: None,
                }),
                Some("close") => Ok(HaServiceCall {
                    domain: "cover".to_string(),
                    service: "close_cover".to_string(),
                    target_ha_id: target,
                    service_data: None,
                }),
                _ => Err(BridgeError::UnsupportedProjection(
                    "cover@1 request requires 'action' (open/close/stop) or 'position' (0.0..=1.0)"
                        .to_string(),
                )),
            }
        }
        HaDomain::MediaPlayer => {
            if *schema == schema_switch() {
                let on = required_bool(payload, "on")?;
                Ok(HaServiceCall {
                    domain: "media_player".to_string(),
                    service: if on { "turn_on" } else { "turn_off" }.to_string(),
                    target_ha_id: target,
                    service_data: None,
                })
            } else if *schema == schema_state() {
                if let Some(vol) = payload.get("volume_level").and_then(Value::as_f64) {
                    return Ok(HaServiceCall {
                        domain: "media_player".to_string(),
                        service: "volume_set".to_string(),
                        target_ha_id: target,
                        service_data: Some(json!({ "volume_level": vol.clamp(0.0, 1.0) })),
                    });
                }
                let desired = required_str(payload, "state")?.to_ascii_lowercase();
                let service = match desired.as_str() {
                    "play" | "playing" => "media_play",
                    "pause" | "paused" => "media_pause",
                    "stop" | "idle" => "media_stop",
                    "on" => "turn_on",
                    "off" => "turn_off",
                    other => {
                        return Err(BridgeError::UnsupportedProjection(format!(
                            "unsupported media_player state '{other}'"
                        )));
                    }
                };
                Ok(HaServiceCall {
                    domain: "media_player".to_string(),
                    service: service.to_string(),
                    target_ha_id: target,
                    service_data: None,
                })
            } else {
                Err(BridgeError::UnsupportedProjection(format!(
                    "media_player does not accept schema '{schema}'"
                )))
            }
        }
        HaDomain::Vacuum => {
            if *schema == schema_switch() {
                let on = required_bool(payload, "on")?;
                Ok(HaServiceCall {
                    domain: "vacuum".to_string(),
                    service: if on { "start" } else { "return_to_base" }.to_string(),
                    target_ha_id: target,
                    service_data: None,
                })
            } else if *schema == schema_state() {
                let desired = required_str(payload, "state")?.to_ascii_lowercase();
                let service = match desired.as_str() {
                    "start" | "cleaning" => "start",
                    "pause" | "paused" => "pause",
                    "stop" => "stop",
                    "return_to_base" | "dock" | "returning" => "return_to_base",
                    other => {
                        return Err(BridgeError::UnsupportedProjection(format!(
                            "unsupported vacuum state '{other}'"
                        )));
                    }
                };
                Ok(HaServiceCall {
                    domain: "vacuum".to_string(),
                    service: service.to_string(),
                    target_ha_id: target,
                    service_data: None,
                })
            } else {
                Err(BridgeError::UnsupportedProjection(format!(
                    "vacuum does not accept schema '{schema}'"
                )))
            }
        }
        HaDomain::Sensor | HaDomain::BinarySensor | HaDomain::Person | HaDomain::Other(_) => {
            Err(BridgeError::UnsupportedProjection(format!(
                "domain '{}' is read-only and does not accept outbound requests",
                domain.as_str()
            )))
        }
    }
}

/// Recursively removes sensitive credential/PIN fields (`code`, `pin`, `passcode`,
/// `password`, `secret`, `token`, `access_token`, `authorization`) so they are never
/// echoed onto the non-ephemeral Wrath event bus.
pub fn strip_sensitive_fields(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut clean = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(k) {
                    continue;
                }
                clean.insert(k.clone(), strip_sensitive_fields(v));
            }
            Value::Object(clean)
        }
        Value::Array(items) => Value::Array(items.iter().map(strip_sensitive_fields).collect()),
        other => other.clone(),
    }
}

fn is_sensitive_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "code"
            | "pin"
            | "pin_code"
            | "pincode"
            | "passcode"
            | "password"
            | "secret"
            | "token"
            | "access_token"
            | "refresh_token"
            | "authorization"
            | "api_key"
    )
}

/// Builds a sanitized confirmation payload for a correlated Wrath `Response` Event
/// after Home Assistant confirms `call_service` succeeded.
///
/// Always strips sensitive fields such as lock `code`/`pin` before emitting onto the bus.
pub fn service_confirmation_payload(
    call: &HaServiceCall,
    request_payload: &Value,
    ha_result: Option<&Value>,
) -> Value {
    let sanitized_request = strip_sensitive_fields(request_payload);
    let mut map = match sanitized_request {
        Value::Object(existing) => existing,
        _ => Map::new(),
    };
    map.insert("confirmed".to_string(), Value::Bool(true));
    map.insert(
        "ha_service".to_string(),
        Value::String(format!("{}.{}", call.domain, call.service)),
    );
    map.insert(
        "ha_target".to_string(),
        Value::String(call.target_ha_id.clone()),
    );
    if let Some(res) = ha_result {
        if !res.is_null() {
            map.insert("ha_result".to_string(), strip_sensitive_fields(res));
        }
    }
    Value::Object(map)
}

fn is_temperature_sensor(state: &HaStateObject) -> bool {
    if state
        .attr_str(WIRE_ATTR_CLASS)
        .is_some_and(|c| c.eq_ignore_ascii_case("temperature"))
    {
        return true;
    }
    matches!(
        state.attr_str(WIRE_ATTR_UNIT).map(str::trim),
        Some("°C" | "C" | "°F" | "F" | "K")
    )
}

fn is_humidity_sensor(state: &HaStateObject) -> bool {
    state
        .attr_str(WIRE_ATTR_CLASS)
        .is_some_and(|c| c.eq_ignore_ascii_case("humidity"))
}

fn is_motion_binary_sensor(state: &HaStateObject) -> bool {
    state.attr_str(WIRE_ATTR_CLASS).is_some_and(|c| {
        matches!(
            c.to_ascii_lowercase().as_str(),
            "motion" | "occupancy" | "presence"
        )
    })
}

fn required_bool(payload: &Value, key: &str) -> Result<bool, BridgeError> {
    payload
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| BridgeError::UnsupportedProjection(format!("missing boolean field '{key}'")))
}

fn required_str<'a>(payload: &'a Value, key: &str) -> Result<&'a str, BridgeError> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| BridgeError::UnsupportedProjection(format!("missing string field '{key}'")))
}

fn extract_brightness_level(payload: &Value) -> Result<f64, BridgeError> {
    if let Some(level) = payload.get("level").and_then(Value::as_f64) {
        return Ok(level.clamp(0.0, 1.0));
    }
    if let Some(pct) = payload.get("brightness_pct").and_then(Value::as_f64) {
        return Ok((pct / 100.0).clamp(0.0, 1.0));
    }
    Err(BridgeError::UnsupportedProjection(
        "brightness@1 request requires numeric 'level' (0.0..=1.0) or 'brightness_pct' (0..=100)"
            .to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_normalization_sanitizes_areas_and_handles_unassigned() {
        let prefix = Path::new("/ha").unwrap();
        assert_eq!(
            build_thing_path(&prefix, Some("Living Room!"), "light.Main_Lamp")
                .unwrap()
                .as_str(),
            "/ha/living_room/light.main_lamp"
        );
        assert_eq!(
            build_thing_path(&prefix, None, "sensor.outdoor_temp")
                .unwrap()
                .as_str(),
            "/ha/unassigned/sensor.outdoor_temp"
        );
    }

    #[test]
    fn stable_key_prefers_unique_id_over_ha_id() {
        let reg = HaRegistryItem {
            ha_id: "light.renamed_lamp".to_string(),
            unique_id: Some("mac-aa-bb-cc".to_string()),
            area_id: Some("kitchen".to_string()),
            device_id: None,
            name: None,
            original_name: None,
            platform: Some("zigbee".to_string()),
            disabled_by: None,
            entity_category: None,
            hidden_by: None,
        };
        assert_eq!(
            stable_ha_key("light.renamed_lamp", Some(&reg)),
            "uid:zigbee:mac-aa-bb-cc"
        );
        assert_eq!(
            stable_ha_key("light.fallback", None),
            "id:light.fallback"
        );
    }

    #[test]
    fn light_and_sensor_and_lock_projections_are_pure_and_normalized() {
        let light = HaStateObject::new(
            "light.kitchen_ceiling",
            "on",
            json!({ "brightness": 128 }),
        );
        let facts = project_ha_state(&light);
        assert!(facts
            .iter()
            .any(|f| f.schema == schema_switch() && f.payload["on"] == true));
        let bright = facts
            .iter()
            .find(|f| f.schema == schema_brightness())
            .unwrap();
        let level = bright.payload["level"].as_f64().unwrap();
        assert!((level - 128.0 / 255.0).abs() < 0.001);

        let temp_f = HaStateObject::new(
            "sensor.patio_temp",
            "68.0",
            json!({ "device_class": "temperature", "unit_of_measurement": "°F" }),
        );
        let temp_facts = project_ha_state(&temp_f);
        let t = temp_facts
            .iter()
            .find(|f| f.schema == schema_temperature())
            .unwrap();
        assert!((t.payload["celsius"].as_f64().unwrap() - 20.0).abs() < 0.001);

        let lock = HaStateObject::new("lock.front_door", "locked", json!({}));
        let (_emitted, accepted) = schemas_for_state(&lock);
        assert_eq!(accepted, vec![schema_lock()]);
        assert!(translate_request_to_service(
            "lock.front_door",
            &HaDomain::Lock,
            &schema_state(),
            &json!({ "state": "unlocked" }),
        )
        .is_err());

        let unlock_call = translate_request_to_service(
            "lock.front_door",
            &HaDomain::Lock,
            &schema_lock(),
            &json!({ "locked": false, "code": "4829" }),
        )
        .unwrap();
        assert_eq!(unlock_call.domain, "lock");
        assert_eq!(unlock_call.service, "unlock");
        assert_eq!(unlock_call.service_data, Some(json!({ "code": "4829" })));

        // Confirmation payload MUST strip sensitive code/pin fields!
        let conf = service_confirmation_payload(
            &unlock_call,
            &json!({ "locked": false, "code": "4829", "pin": "9999" }),
            Some(&json!({ "context": { "id": "ctx-1" }, "token": "leaked" })),
        );
        assert_eq!(conf["locked"], json!(false));
        assert_eq!(conf["confirmed"], json!(true));
        assert!(conf.get("code").is_none());
        assert!(conf.get("pin").is_none());
        assert!(conf["ha_result"].get("token").is_none());
    }

    #[test]
    fn climate_range_fan_and_cover_tilt_round_trip() {
        let state = HaStateObject::new(
            "climate.zone",
            "heat_cool",
            json!({"target_temp_low":68,"target_temp_high":77}),
        );
        let facts = project_ha_state_with_context(&state, TemperatureUnit::Fahrenheit, false);
        let range = &facts
            .iter()
            .find(|f| f.schema == schema_thermostat())
            .unwrap()
            .payload;
        assert_eq!(range["heat_setpoint_celsius"], 20.0);
        assert_eq!(range["cool_setpoint_celsius"], 25.0);
        let call = translate_request_to_service_with_unit(
            "climate.zone",
            &HaDomain::Climate,
            &schema_thermostat(),
            range,
            TemperatureUnit::Fahrenheit,
        )
        .unwrap();
        assert_eq!(
            call.service_data.unwrap(),
            json!({"target_temp_low":68.0,"target_temp_high":77.0,"hvac_mode":"heat_cool"})
        );
        let fan = HaStateObject::new("fan.zone", "on", json!({"percentage":45}));
        let schema = wrath_adapter_sdk::schemas::fan();
        assert!(schemas_for_state(&fan).1.contains(&schema));
        assert_eq!(
            project_ha_state(&fan)[0].payload,
            json!({"on":true,"speed":45.0})
        );
        let speed =
            translate_request_to_service("fan.zone", &HaDomain::Fan, &schema, &json!({"speed":65}))
                .unwrap();
        assert_eq!(speed.service, "set_percentage");
        assert_eq!(speed.service_data.unwrap()["percentage"], 65);
        let tilt = translate_request_to_service(
            "cover.zone",
            &HaDomain::Cover,
            &schema_cover(),
            &json!({"tilt":0.8}),
        )
        .unwrap();
        assert_eq!(tilt.service_data.unwrap()["tilt_position"], 80);
    }

    #[test]
    fn climate_write_converts_celsius_to_fahrenheit_when_ha_uses_fahrenheit() {
        let call = translate_request_to_service_with_unit(
            "climate.main_hvac",
            &HaDomain::Climate,
            &schema_thermostat(),
            &json!({ "target_celsius": 22.5, "mode": "heat" }),
            TemperatureUnit::Fahrenheit,
        )
        .unwrap();
        assert_eq!(call.domain, "climate");
        assert_eq!(call.service, "set_temperature");
        // 22.5 °C == 72.5 °F
        assert_eq!(
            call.service_data,
            Some(json!({ "temperature": 72.5, "hvac_mode": "heat" }))
        );
    }

    #[test]
    fn all_ten_domains_project_cleanly() {
        let cases = [
            HaStateObject::new("light.desk", "on", json!({"brightness": 255})),
            HaStateObject::new("switch.coffee", "off", json!({})),
            HaStateObject::new("sensor.bath_hum", "55", json!({"device_class": "humidity"})),
            HaStateObject::new(
                "binary_sensor.hall_motion",
                "on",
                json!({"device_class": "motion"}),
            ),
            HaStateObject::new(
                "climate.main",
                "heat",
                json!({"temperature": 21.5, "current_temperature": 20.0}),
            ),
            HaStateObject::new("lock.front", "locked", json!({})),
            HaStateObject::new("cover.blinds", "open", json!({"current_position": 100})),
            HaStateObject::new("media_player.living", "playing", json!({})),
            HaStateObject::new("person.alex", "home", json!({})),
            HaStateObject::new("vacuum.rover", "cleaning", json!({})),
        ];
        for state in &cases {
            let facts = project_ha_state(state);
            assert!(
                facts.iter().any(|f| f.schema == schema_state()),
                "every domain should emit state@1: {}",
                state.ha_id
            );
        }
    }

    #[test]
    fn outbound_service_translations_cover_all_controllable_domains() {
        let sw = translate_request_to_service(
            "switch.coffee",
            &HaDomain::Switch,
            &schema_switch(),
            &json!({ "on": true }),
        )
        .unwrap();
        assert_eq!(
            (sw.domain.as_str(), sw.service.as_str()),
            ("switch", "turn_on")
        );

        let br_off = translate_request_to_service(
            "light.desk",
            &HaDomain::Light,
            &schema_brightness(),
            &json!({ "level": 0.0 }),
        )
        .unwrap();
        assert_eq!(
            (br_off.domain.as_str(), br_off.service.as_str()),
            ("light", "turn_off")
        );

        let cover_pos = translate_request_to_service(
            "cover.blinds",
            &HaDomain::Cover,
            &schema_cover(),
            &json!({ "position": 0.45 }),
        )
        .unwrap();
        assert_eq!(cover_pos.service, "set_cover_position");
        assert_eq!(cover_pos.service_data, Some(json!({ "position": 45 })));

        // Cover rejects generic state@1 to enforce SafetyClass::Critical.
        assert!(translate_request_to_service(
            "cover.blinds",
            &HaDomain::Cover,
            &schema_state(),
            &json!({ "state": "open" }),
        )
        .is_err());

        let media_vol = translate_request_to_service(
            "media_player.living",
            &HaDomain::MediaPlayer,
            &schema_state(),
            &json!({ "volume_level": 0.75 }),
        )
        .unwrap();
        assert_eq!(media_vol.service, "volume_set");

        let vac_start = translate_request_to_service(
            "vacuum.rover",
            &HaDomain::Vacuum,
            &schema_switch(),
            &json!({ "on": true }),
        )
        .unwrap();
        assert_eq!(
            (vac_start.domain.as_str(), vac_start.service.as_str()),
            ("vacuum", "start")
        );

        let vac_dock = translate_request_to_service(
            "vacuum.rover",
            &HaDomain::Vacuum,
            &schema_switch(),
            &json!({ "on": false }),
        )
        .unwrap();
        assert_eq!(vac_dock.service, "return_to_base");

        // Person and BinarySensor are strictly read-only.
        assert!(translate_request_to_service(
            "person.alex",
            &HaDomain::Person,
            &schema_state(),
            &json!({ "state": "home" }),
        )
        .is_err());
        assert!(translate_request_to_service(
            "binary_sensor.hall_motion",
            &HaDomain::BinarySensor,
            &schema_motion(),
            &json!({ "detected": true }),
        )
        .is_err());
    }

    #[test]
    fn friendly_name_slugification_and_leaf_priority() {
        assert_eq!(
            slugify_friendly_name("Main Bath - Vanity (Left)"),
            Some("main_bath_vanity_left".to_string())
        );
        assert_eq!(
            slugify_friendly_name("Guest's Lamp"),
            Some("guests_lamp".to_string())
        );
        assert_eq!(slugify_friendly_name("   !!!  "), None);

        let dev = HaDeviceItem {
            id: "dev-1".to_string(),
            area_id: Some("kitchen".to_string()),
            name_by_user: Some("Island Dimmer".to_string()),
            name: Some("Dimmer 00-00-01".to_string()),
        };
        let reg = HaRegistryItem {
            ha_id: "light.wall_dimmer_01".to_string(),
            unique_id: Some("uid-dim-1".to_string()),
            area_id: None,
            device_id: Some("dev-1".to_string()),
            name: Some("Registry Name".to_string()),
            original_name: Some("Original Name".to_string()),
            platform: Some("insteon".to_string()),
            disabled_by: None,
            entity_category: None,
            hidden_by: None,
        };

        // 1. friendly_name wins when present.
        let with_friendly = HaStateObject::new(
            "light.wall_dimmer_01",
            "on",
            json!({ "friendly_name": "Kitchen Pendant" }),
        );
        assert_eq!(
            resolve_leaf_segment(&with_friendly, Some(&reg), Some(&dev)),
            "kitchen_pendant"
        );

        // 2. Falls back to registry.name when friendly_name is absent.
        let no_friendly = HaStateObject::new("light.wall_dimmer_01", "on", json!({}));
        assert_eq!(
            resolve_leaf_segment(&no_friendly, Some(&reg), Some(&dev)),
            "registry_name"
        );

        // 3. Falls back to registry.original_name when registry.name is None.
        let reg_orig_only = HaRegistryItem {
            name: None,
            ..reg.clone()
        };
        assert_eq!(
            resolve_leaf_segment(&no_friendly, Some(&reg_orig_only), Some(&dev)),
            "original_name"
        );

        // 4. Falls back to device.name_by_user when entity names are absent.
        let reg_unnamed = HaRegistryItem {
            name: None,
            original_name: None,
            ..reg
        };
        assert_eq!(
            resolve_leaf_segment(&no_friendly, Some(&reg_unnamed), Some(&dev)),
            "island_dimmer"
        );

        // 5. Falls back to sanitized ha_id when no friendly/registry/device user name exists.
        assert_eq!(
            resolve_leaf_segment(&no_friendly, Some(&reg_unnamed), None),
            "light.wall_dimmer_01"
        );
    }

    #[test]
    fn cover_projection_and_critical_request_translation() {
        let blinds = HaStateObject::new(
            "cover.living_blinds",
            "open",
            json!({ "current_position": 75, "current_tilt_position": 50 }),
        );
        let (emitted, accepted) = schemas_for_state(&blinds);
        assert!(emitted.contains(&schema_cover()));
        assert_eq!(accepted, vec![schema_cover()]);

        let facts = project_ha_state(&blinds);
        let cover_fact = facts.iter().find(|f| f.schema == schema_cover()).unwrap();
        assert_eq!(cover_fact.payload["state"], json!("open"));
        assert_eq!(cover_fact.payload["position"], json!(0.75));
        assert_eq!(cover_fact.payload["tilt"], json!(0.5));

        // Cover without current_position infers canonical position from state.
        let closed_door = HaStateObject::new("cover.garage_door", "closed", json!({}));
        let closed_fact = project_ha_state(&closed_door)
            .into_iter()
            .find(|f| f.schema == schema_cover())
            .unwrap();
        assert_eq!(closed_fact.payload["state"], json!("closed"));
        assert_eq!(closed_fact.payload["position"], json!(0.0));

        let opening_no_pos = HaStateObject::new("cover.garage_door", "opening", json!({}));
        let opening_fact = project_ha_state(&opening_no_pos)
            .into_iter()
            .find(|f| f.schema == schema_cover())
            .unwrap();
        assert_eq!(opening_fact.payload["state"], json!("opening"));
        assert!(
            opening_fact.payload.get("position").is_none(),
            "transitional cover state without current_position must not fabricate a position"
        );

        let unavail = HaStateObject::new("cover.garage_door", "unavailable", json!({}));
        let unavail_fact = project_ha_state(&unavail)
            .into_iter()
            .find(|f| f.schema == schema_cover())
            .unwrap();
        assert_eq!(unavail_fact.payload["state"], json!("unavailable"));
        assert!(unavail_fact.payload.get("position").is_none());

        // Outbound cover@1 requests map cleanly to HA cover services.
        let open_call = translate_request_to_service(
            "cover.garage_door",
            &HaDomain::Cover,
            &schema_cover(),
            &json!({ "action": "open" }),
        )
        .unwrap();
        assert_eq!((open_call.domain.as_str(), open_call.service.as_str()), ("cover", "open_cover"));

        let close_call = translate_request_to_service(
            "cover.garage_door",
            &HaDomain::Cover,
            &schema_cover(),
            &json!({ "action": "close" }),
        )
        .unwrap();
        assert_eq!((close_call.domain.as_str(), close_call.service.as_str()), ("cover", "close_cover"));

        let stop_call = translate_request_to_service(
            "cover.garage_door",
            &HaDomain::Cover,
            &schema_cover(),
            &json!({ "action": "stop" }),
        )
        .unwrap();
        assert_eq!((stop_call.domain.as_str(), stop_call.service.as_str()), ("cover", "stop_cover"));

        let pos_full = translate_request_to_service(
            "cover.garage_door",
            &HaDomain::Cover,
            &schema_cover(),
            &json!({ "position": 1.0 }),
        )
        .unwrap();
        assert_eq!(pos_full.service, "open_cover");

        let pos_zero = translate_request_to_service(
            "cover.garage_door",
            &HaDomain::Cover,
            &schema_cover(),
            &json!({ "position": 0.0 }),
        )
        .unwrap();
        assert_eq!(pos_zero.service, "close_cover");

        let pos_mid = translate_request_to_service(
            "cover.living_blinds",
            &HaDomain::Cover,
            &schema_cover(),
            &json!({ "position": 0.35 }),
        )
        .unwrap();
        assert_eq!(pos_mid.service, "set_cover_position");
        assert_eq!(pos_mid.service_data, Some(json!({ "position": 35 })));

        // Out-of-range position, ambiguous action+position, and state-only fact replay must fail.
        assert!(translate_request_to_service(
            "cover.living_blinds",
            &HaDomain::Cover,
            &schema_cover(),
            &json!({ "position": 1.5 }),
        )
        .is_err());
        assert!(translate_request_to_service(
            "cover.living_blinds",
            &HaDomain::Cover,
            &schema_cover(),
            &json!({ "action": "close", "position": 0.5 }),
        )
        .is_err());
        assert!(translate_request_to_service(
            "cover.living_blinds",
            &HaDomain::Cover,
            &schema_cover(),
            &json!({ "state": "open" }),
        )
        .is_err());
    }

    #[test]
    fn climate_missing_or_null_temperature_never_emits_minus_17_8_celsius_and_includes_unit() {
        // 1. Missing and null attributes on a Fahrenheit thermostat MUST NOT become -17.8°C!
        let missing_f = HaStateObject::new(
            "climate.upstairs",
            "off",
            json!({
                "current_temperature": null,
                "temperature": null,
                "min_temp": 45
            }),
        );
        let facts = project_ha_state_with_context(&missing_f, TemperatureUnit::Fahrenheit, false);
        let therm = facts
            .iter()
            .find(|f| f.schema == schema_thermostat())
            .unwrap();
        assert_eq!(therm.payload["mode"], json!("off"));
        assert_eq!(therm.payload["unit"], json!("F"));
        assert!(therm.payload.get("current_celsius").is_none());
        assert!(therm.payload.get("target_celsius").is_none());
        assert!(
            facts.iter().all(|f| f.schema != schema_temperature()),
            "missing current_temperature must not emit temperature@1"
        );

        // 2. Uninitialized 0°F sentinel on a Fahrenheit thermostat MUST NOT become -17.8°C!
        let zero_sentinel_f = HaStateObject::new(
            "climate.upstairs",
            "off",
            json!({
                "current_temperature": 0,
                "temperature": 0,
                "min_temp": 45
            }),
        );
        let zero_facts =
            project_ha_state_with_context(&zero_sentinel_f, TemperatureUnit::Fahrenheit, false);
        let zero_therm = zero_facts
            .iter()
            .find(|f| f.schema == schema_thermostat())
            .unwrap();
        assert_eq!(zero_therm.payload["unit"], json!("F"));
        assert!(zero_therm.payload.get("current_celsius").is_none());
        assert!(zero_therm.payload.get("target_celsius").is_none());

        // 3. Valid Fahrenheit reading converts cleanly AND includes unit: "F".
        let valid_f = HaStateObject::new(
            "climate.main",
            "heat",
            json!({
                "current_temperature": 68.0,
                "temperature": 71.6,
                "min_temp": 45,
                "hvac_action": "heating"
            }),
        );
        let valid_facts =
            project_ha_state_with_context(&valid_f, TemperatureUnit::Fahrenheit, false);
        let valid_therm = valid_facts
            .iter()
            .find(|f| f.schema == schema_thermostat())
            .unwrap();
        assert_eq!(valid_therm.payload["unit"], json!("F"));
        assert!((valid_therm.payload["current_celsius"].as_f64().unwrap() - 20.0).abs() < 0.001);
        assert!((valid_therm.payload["target_celsius"].as_f64().unwrap() - 22.0).abs() < 0.001);

        // 4. Valid Celsius thermostat includes unit: "C" and preserves 0.0°C legitimately.
        let valid_c = HaStateObject::new(
            "climate.garage",
            "heat",
            json!({
                "current_temperature": 0.0,
                "temperature": 10.0,
                "min_temp": 5.0
            }),
        );
        let c_facts = project_ha_state_with_context(&valid_c, TemperatureUnit::Celsius, false);
        let c_therm = c_facts
            .iter()
            .find(|f| f.schema == schema_thermostat())
            .unwrap();
        assert_eq!(c_therm.payload["unit"], json!("C"));
        assert_eq!(c_therm.payload["current_celsius"], json!(0.0));
        // 5. Genuine 0°F freezer setpoint (within min_temp=-10..max_temp=20) is preserved.
        let freezer_f = HaStateObject::new(
            "climate.chest_freezer",
            "cool",
            json!({
                "current_temperature": 0.0,
                "temperature": 0.0,
                "min_temp": -10.0,
                "max_temp": 20.0
            }),
        );
        let freezer_facts =
            project_ha_state_with_context(&freezer_f, TemperatureUnit::Fahrenheit, false);
        let freezer_therm = freezer_facts
            .iter()
            .find(|f| f.schema == schema_thermostat())
            .unwrap();
        assert_eq!(freezer_therm.payload["unit"], json!("F"));
        assert!((freezer_therm.payload["target_celsius"].as_f64().unwrap() - (-17.7778)).abs() < 0.001);
        assert!((freezer_therm.payload["current_celsius"].as_f64().unwrap() - (-17.7778)).abs() < 0.001);
    }

    #[test]
    fn light_without_brightness_emits_full_level_when_dimmable_and_hides_brightness_for_onoff_lights()
    {
        // 1. Dimmable light that is ON with missing brightness -> advertises brightness@1 and emits level=1.0!
        let dimmable_on_no_attr = HaStateObject::new(
            "light.hall_dimmer",
            "on",
            json!({ "supported_color_modes": ["brightness"] }),
        );
        let (emitted, accepted) = schemas_for_state(&dimmable_on_no_attr);
        assert!(emitted.contains(&schema_brightness()));
        assert!(accepted.contains(&schema_brightness()));
        let facts = project_ha_state(&dimmable_on_no_attr);
        let br = facts.iter().find(|f| f.schema == schema_brightness()).unwrap();
        assert_eq!(br.payload["level"], json!(1.0));

        // 2. Dimmable light that is OFF with missing brightness -> emits level=0.0.
        let dimmable_off = HaStateObject::new(
            "light.hall_dimmer",
            "off",
            json!({ "supported_color_modes": ["color_temp"] }),
        );
        let off_facts = project_ha_state(&dimmable_off);
        let off_br = off_facts
            .iter()
            .find(|f| f.schema == schema_brightness())
            .unwrap();
        assert_eq!(off_br.payload["level"], json!(0.0));

        // 3. On/off-only light (`supported_color_modes: ["onoff"]`) -> MUST NOT advertise or emit brightness@1!
        let onoff_on = HaStateObject::new(
            "light.porch_relay",
            "on",
            json!({ "supported_color_modes": ["onoff"] }),
        );
        let (onoff_emitted, onoff_accepted) = schemas_for_state(&onoff_on);
        assert!(!onoff_emitted.contains(&schema_brightness()));
        assert!(!onoff_accepted.contains(&schema_brightness()));
        assert!(onoff_emitted.contains(&schema_switch()));
        assert!(onoff_accepted.contains(&schema_switch()));
        let onoff_facts = project_ha_state(&onoff_on);
        assert!(onoff_facts.iter().all(|f| f.schema != schema_brightness()));
        assert!(onoff_facts
            .iter()
            .any(|f| f.schema == schema_switch() && f.payload["on"] == json!(true)));
    }
}
