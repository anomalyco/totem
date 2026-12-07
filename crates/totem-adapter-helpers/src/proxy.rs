//! Virtual Proxy helpers: synthetic switches, lights, covers, locks and sensors that mirror a
//! target Thing with optional failover, optional calibrated/inverted transforms, causal Fact
//! chaining, live repointing, and zero-laundering Request forwarding.
//!
//! # Invariants
//!
//! - **Parse, don't validate:** [`ProxyConfig::parse`] turns untrusted configuration into a
//!   [`ParsedProxy`] whose paths, non-empty deduplicated traits, and transform compatibility are
//!   already proven. Illegal combinations (such as `Invert` on `temperature@1` or `lock@1`, or
//!   `Linear` with zero/non-finite scale or on boolean/critical traits) cannot exist in a
//!   [`ParsedProxy`].
//! - **Acyclic dependency graph:** startup validation and live `helper.proxy.repoint@1` both check
//!   the shared [`DependencyGraph`] so no direct or indirect cycle (including through groups,
//!   aggregate sensors, or utility meters) can ever be installed or created at runtime.
//! - **Critical stays Critical:** proxying `lock@1`, `cover@1`, `blind@1`, `valve@1`, or
//!   `security_system@1` registers the canonical SDK descriptors (preserving `SafetyClass::Critical`
//!   and protected kinds) and never emits optimistic state on writes.
//! - **No permission laundering:** incoming Requests are forwarded strictly via
//!   `AdapterContext::request_for_caller` (decisions 0008 and 0010), preserving the caller's
//!   principal, causality, hop budget, and assistant-taint.
//! - **Causal Fact chaining:** mirrored Facts (including failover transitions) are emitted via
//!   `ThingHandle::emit_caused_by` (`Event::derived_from`), preserving `caused_by` and `trace_id`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::watch;
use tokio::task::JoinSet;
use totem_adapter_sdk::schemas as sdk_schemas;
use totem_adapter_sdk::totem_core::{
    AdapterContext, BusAction, CorrelationId, DeliveryClass, Event, EventKind, Grant,
    GrantConstraints, GrantEffect, GrantTarget, Origin, Path, PathGlob, PrincipalId,
    PrincipalSession, RejectionReason, Schema, SchemaName, SchemaPattern, ThingId,
};
use totem_adapter_sdk::{
    AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext, SdkError, SdkResult,
    ThingHandle,
};

use crate::config::{parse_path, validate_name, HelpersConfig, MAX_FANOUT_DEADLINE_MS};
use crate::error::{HelpersError, HelpersResult};
use crate::{names, schemas};

/// Maximum number of traits one proxy may expose.
pub const MAX_PROXY_TRAITS: usize = 16;

/// Hop budget a forwarded proxy Request may carry, matching the `max_hops`
/// constraint put on the proxy's `Request` grant.
pub const MAX_PROXY_HOPS: u8 = 8;

/// Bounded queue depth of every proxy observer route.
const OBSERVER_CAPACITY: usize = 256;

/// Optional value transform applied by a proxy between its source and its own Thing.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProxyTransform {
    /// Pass payloads through unchanged.
    #[default]
    None,
    /// Invert a boolean trait (`switch@1`, `contact@1`, `motion@1`, `occupancy@1`, `leak@1`,
    /// `smoke@1`, `outlet@1`). Rejected at parse time for numeric sensors, locks, covers, blinds,
    /// valves, or security systems.
    Invert,
    /// Apply `value * scale + offset` to a numeric sensor trait (`temperature@1`, `humidity@1`,
    /// `power@1`, `power.watts@1`, `energy@1`, `energy.kwh@1`, `illuminance@1`, `battery@1`).
    /// Requires finite non-zero `scale` and finite `offset`; rejected at parse time for booleans,
    /// locks, covers, blinds, valves, or security systems.
    Linear {
        /// Multiplicative factor; must be finite and non-zero.
        scale: f64,
        /// Additive offset; must be finite.
        offset: f64,
    },
}

/// Declarative configuration for one virtual Proxy Thing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// Absolute Thing path of the proxy (must live under the adapter's `owned_prefix`).
    pub path: String,
    /// Optional human-readable display name published via `name@1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Primary target device path to mirror (and forward commands to unless `read_only`).
    pub target: String,
    /// Optional backup device path used automatically when the primary's `availability@1`
    /// goes `stale`, `down`, or `offline`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    /// Non-empty subset of proxied traits (for example `["switch@1"]`, `["temperature@1"]`,
    /// `["lock@1"]`).
    pub traits: Vec<String>,
    /// Optional transform applied to proxied values.
    #[serde(default)]
    pub transform: ProxyTransform,
    /// When `true`, the proxy emits Facts only and accepts zero Requests.
    #[serde(default)]
    pub read_only: bool,
}

impl ProxyConfig {
    /// Creates a read-write proxy config with no transform and no fallback.
    pub fn new(
        path: impl Into<String>,
        target: impl Into<String>,
        traits: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            path: path.into(),
            name: None,
            target: target.into(),
            fallback: None,
            traits: traits.into_iter().map(Into::into).collect(),
            transform: ProxyTransform::None,
            read_only: false,
        }
    }

    /// Sets the optional display name published via `name@1`.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Sets the optional fallback target device path for automatic failover.
    pub fn with_fallback(mut self, fallback: impl Into<String>) -> Self {
        self.fallback = Some(fallback.into());
        self
    }

    /// Sets the value transform applied to proxied readings (and inverted commands).
    pub fn with_transform(mut self, transform: ProxyTransform) -> Self {
        self.transform = transform;
        self
    }

    /// Marks whether this proxy is read-only (Facts only, zero Requests accepted).
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Parses and validates this proxy configuration into a [`ParsedProxy`].
    ///
    /// # Errors
    ///
    /// Rejects invalid paths, invalid names, self-targeting, duplicate target/fallback, empty or
    /// oversized trait lists, unknown/duplicate traits, and incompatible transforms.
    pub fn parse(&self) -> HelpersResult<ParsedProxy> {
        let path = parse_path(&self.path)?;
        if let Some(name) = &self.name {
            validate_name(name)?;
        }
        let target = parse_path(&self.target)?;
        if target == path {
            return Err(HelpersError::GroupCycle(format!(
                "proxy '{}' cannot target itself",
                self.path
            )));
        }
        let fallback = match &self.fallback {
            Some(raw) => {
                let parsed = parse_path(raw)?;
                if parsed == path {
                    return Err(HelpersError::GroupCycle(format!(
                        "proxy '{}' cannot use itself as fallback",
                        self.path
                    )));
                }
                if parsed == target {
                    return Err(HelpersError::Config(format!(
                        "proxy '{}' fallback cannot equal target '{}'",
                        self.path, self.target
                    )));
                }
                Some(parsed)
            }
            None => None,
        };

        if self.traits.is_empty() {
            return Err(HelpersError::Config(
                "a proxy needs at least one trait".to_owned(),
            ));
        }
        if self.traits.len() > MAX_PROXY_TRAITS {
            return Err(HelpersError::TooMany {
                what: "proxy traits",
                actual: self.traits.len(),
                max: MAX_PROXY_TRAITS,
            });
        }

        let mut seen: BTreeSet<SchemaName> = BTreeSet::new();
        let mut parsed_traits = Vec::with_capacity(self.traits.len());
        for raw in &self.traits {
            let spec = parse_proxy_trait(raw)?;
            if !seen.insert(spec.schema.clone()) {
                return Err(HelpersError::Config(format!(
                    "duplicate proxy trait '{}'",
                    spec.schema
                )));
            }
            parsed_traits.push(spec);
        }

        let transform = parse_transform(self.transform, &parsed_traits)?;

        Ok(ParsedProxy {
            path,
            name: self.name.clone(),
            target,
            fallback,
            traits: parsed_traits,
            transform,
            read_only: self.read_only,
        })
    }

    /// Validates this proxy's configuration by parsing it into a [`ParsedProxy`].
    pub fn validate(&self) -> HelpersResult<()> {
        self.parse().map(|_| ())
    }
}

/// Classification of a supported proxied trait, proving at parse time what transforms and
/// commands are legal for it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TraitKind {
    /// Boolean trait whose primary field can be inverted.
    Boolean {
        /// Primary boolean JSON field name.
        field: &'static str,
        /// Optional complementary boolean field inverted alongside `field`.
        complement_field: Option<&'static str>,
        /// Whether this trait accepts actuator Requests.
        commandable: bool,
    },
    /// Numeric sensor trait eligible for `Linear { scale, offset }` calibration.
    NumericSensor {
        /// Primary numeric JSON field name.
        field: &'static str,
        /// Optional mirror numeric field scaled alongside `field`.
        mirror_field: Option<&'static str>,
        /// Optional inclusive schema lower bound.
        min: Option<f64>,
        /// Optional inclusive schema upper bound.
        max: Option<f64>,
    },
    /// Standard non-boolean, non-numeric-sensor trait (allows `ProxyTransform::None` only).
    Standard {
        /// Whether this trait accepts actuator Requests.
        commandable: bool,
        /// Whether Facts are retained (`false` for one-shot events like `button@1`).
        retained: bool,
    },
    /// Protected/critical actuator trait (`lock@1`, `cover@1`, `blind@1`, `valve@1`,
    /// `security_system@1`). Allows `ProxyTransform::None` only and never emits optimistic state.
    Protected {
        /// Whether this trait accepts actuator Requests.
        commandable: bool,
    },
}

/// One validated proxied trait paired with its canonical SDK schema descriptor and classification.
#[derive(Debug, Clone)]
pub struct ProxyTrait {
    /// Validated canonical schema name.
    pub schema: SchemaName,
    descriptor: fn() -> Schema,
    /// Proven classification for transform and command rules.
    pub kind: TraitKind,
}

impl ProxyTrait {
    /// Returns the canonical SDK [`Schema`] descriptor for this trait.
    pub fn schema_descriptor(&self) -> Schema {
        (self.descriptor)()
    }

    /// Returns `true` when this trait accepts actuator Requests.
    pub fn is_commandable(&self) -> bool {
        match self.kind {
            TraitKind::Boolean { commandable, .. }
            | TraitKind::Standard { commandable, .. }
            | TraitKind::Protected { commandable } => commandable,
            TraitKind::NumericSensor { .. } => false,
        }
    }

    /// Returns `true` when this trait's Facts are retained (deduplicated against last emit).
    pub fn is_retained(&self) -> bool {
        match self.kind {
            TraitKind::Standard { retained, .. } => retained,
            TraitKind::Boolean { .. }
            | TraitKind::NumericSensor { .. }
            | TraitKind::Protected { .. } => true,
        }
    }
}

/// Validated transform whose numeric parameters and trait compatibility are proven at parse time.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ParsedTransform {
    /// Pass payloads through unchanged.
    None,
    /// Invert boolean trait fields (proven all traits are [`TraitKind::Boolean`]).
    Invert,
    /// Apply `value * scale + offset` (proven finite non-zero `scale`, finite `offset`, and all
    /// traits are [`TraitKind::NumericSensor`]).
    Linear {
        /// Multiplicative factor (finite and non-zero).
        scale: f64,
        /// Additive offset (finite).
        offset: f64,
    },
}

/// Validated, parsed proxy specification ready to install.
#[derive(Debug, Clone)]
pub struct ParsedProxy {
    /// Absolute path of the proxy Thing.
    pub path: Path,
    /// Optional validated display name.
    pub name: Option<String>,
    /// Primary target device path.
    pub target: Path,
    /// Optional fallback device path.
    pub fallback: Option<Path>,
    /// Non-empty deduplicated list of validated traits.
    pub traits: Vec<ProxyTrait>,
    /// Transform proven compatible with `traits`.
    pub transform: ParsedTransform,
    /// Whether this proxy accepts zero Requests.
    pub read_only: bool,
}

/// Availability state parsed from a source Thing's `availability@1` Fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceAvailability {
    /// No `availability@1` Fact observed yet (assumed healthy so sources without availability
    /// reporting work without extra configuration).
    #[default]
    Unknown,
    /// Explicitly healthy (`"up"` or `"online"`).
    Up,
    /// Reading is stale (`"stale"`).
    Stale,
    /// Explicitly unavailable (`"down"` or `"offline"`).
    Down,
}

impl SourceAvailability {
    /// Parses a `status` field from an `availability@1` payload.
    pub fn parse_payload(payload: &Value) -> Option<Self> {
        let status = payload.get("status").and_then(Value::as_str)?;
        match status.trim().to_ascii_lowercase().as_str() {
            "up" | "online" => Some(Self::Up),
            "stale" => Some(Self::Stale),
            "down" | "offline" => Some(Self::Down),
            _ => None,
        }
    }

    /// Returns `true` when this source is considered healthy (`Unknown` or `Up`).
    pub fn is_healthy(self) -> bool {
        matches!(self, Self::Unknown | Self::Up)
    }

    /// Returns the normalized `availability@1` status string when explicitly known.
    fn as_status_str(self) -> Option<&'static str> {
        match self {
            Self::Unknown => None,
            Self::Up => Some("up"),
            Self::Stale => Some("stale"),
            Self::Down => Some("down"),
        }
    }
}

/// Parses a single trait schema string into a validated [`ProxyTrait`].
fn parse_proxy_trait(raw: &str) -> HelpersResult<ProxyTrait> {
    let schema = SchemaName::parse(raw).map_err(|err| {
        HelpersError::UnsupportedSource(format!("invalid trait schema '{raw}': {err}"))
    })?;
    let (descriptor, kind): (fn() -> Schema, TraitKind) = match schema.as_str() {
        "switch@1" => (
            sdk_schemas::switch_schema,
            TraitKind::Boolean {
                field: "on",
                complement_field: None,
                commandable: true,
            },
        ),
        "outlet@1" => (
            sdk_schemas::outlet_schema,
            TraitKind::Boolean {
                field: "on",
                complement_field: None,
                commandable: true,
            },
        ),
        "contact@1" => (
            sdk_schemas::contact_schema,
            TraitKind::Boolean {
                field: "open",
                complement_field: Some("contact"),
                commandable: false,
            },
        ),
        "motion@1" => (
            sdk_schemas::motion_schema,
            TraitKind::Boolean {
                field: "detected",
                complement_field: None,
                commandable: false,
            },
        ),
        "occupancy@1" => (
            sdk_schemas::occupancy_schema,
            TraitKind::Boolean {
                field: "occupied",
                complement_field: None,
                commandable: false,
            },
        ),
        "leak@1" => (
            sdk_schemas::leak_schema,
            TraitKind::Boolean {
                field: "detected",
                complement_field: None,
                commandable: false,
            },
        ),
        "smoke@1" => (
            sdk_schemas::smoke_schema,
            TraitKind::Boolean {
                field: "detected",
                complement_field: None,
                commandable: false,
            },
        ),
        "temperature@1" => (
            sdk_schemas::temperature_schema,
            TraitKind::NumericSensor {
                field: "celsius",
                mirror_field: None,
                min: None,
                max: None,
            },
        ),
        "humidity@1" => (
            sdk_schemas::humidity_schema,
            TraitKind::NumericSensor {
                field: "percent",
                mirror_field: None,
                min: Some(0.0),
                max: Some(100.0),
            },
        ),
        "power@1" => (
            sdk_schemas::power_schema,
            TraitKind::NumericSensor {
                field: "watts",
                mirror_field: None,
                min: None,
                max: None,
            },
        ),
        "power.watts@1" => (
            sdk_schemas::power_watts_schema,
            TraitKind::NumericSensor {
                field: "watts",
                mirror_field: None,
                min: None,
                max: None,
            },
        ),
        "energy@1" => (
            sdk_schemas::energy_schema,
            TraitKind::NumericSensor {
                field: "kwh",
                mirror_field: None,
                min: Some(0.0),
                max: None,
            },
        ),
        "energy.kwh@1" => (
            sdk_schemas::energy_kwh_schema,
            TraitKind::NumericSensor {
                field: "kwh",
                mirror_field: None,
                min: Some(0.0),
                max: None,
            },
        ),
        "illuminance@1" => (
            sdk_schemas::illuminance_schema,
            TraitKind::NumericSensor {
                field: "lux",
                mirror_field: None,
                min: Some(0.0),
                max: None,
            },
        ),
        "battery@1" => (
            sdk_schemas::battery_schema,
            TraitKind::NumericSensor {
                field: "level",
                mirror_field: Some("percent"),
                min: Some(0.0),
                max: Some(100.0),
            },
        ),
        "brightness@1" => (
            sdk_schemas::brightness_schema,
            TraitKind::Standard {
                commandable: true,
                retained: true,
            },
        ),
        "color@1" => (
            sdk_schemas::color_schema,
            TraitKind::Standard {
                commandable: true,
                retained: true,
            },
        ),
        "color_temp@1" => (
            sdk_schemas::color_temp_schema,
            TraitKind::Standard {
                commandable: true,
                retained: true,
            },
        ),
        "thermostat@1" => (
            sdk_schemas::thermostat_schema,
            TraitKind::Standard {
                commandable: true,
                retained: true,
            },
        ),
        "fan@1" => (
            sdk_schemas::fan_schema,
            TraitKind::Standard {
                commandable: true,
                retained: true,
            },
        ),
        "media_player@1" => (
            sdk_schemas::media_player_schema,
            TraitKind::Standard {
                commandable: true,
                retained: true,
            },
        ),
        "button@1" => (
            sdk_schemas::button_schema,
            TraitKind::Standard {
                commandable: false,
                retained: false,
            },
        ),
        "sun@1" => (
            sdk_schemas::sun_schema,
            TraitKind::Standard {
                commandable: false,
                retained: true,
            },
        ),
        "co@1" => (
            sdk_schemas::co_schema,
            TraitKind::Standard {
                commandable: false,
                retained: true,
            },
        ),
        "lock@1" => (
            sdk_schemas::lock_schema,
            TraitKind::Protected { commandable: true },
        ),
        "cover@1" => (
            sdk_schemas::cover_schema,
            TraitKind::Protected { commandable: true },
        ),
        "blind@1" => (
            sdk_schemas::blind_schema,
            TraitKind::Protected { commandable: true },
        ),
        "valve@1" => (
            sdk_schemas::valve_schema,
            TraitKind::Protected { commandable: true },
        ),
        "security_system@1" => (
            sdk_schemas::security_system_schema,
            TraitKind::Protected { commandable: true },
        ),
        other => {
            return Err(HelpersError::UnsupportedSource(format!(
                "trait '{other}' is not a supported proxy trait"
            )));
        }
    };
    Ok(ProxyTrait {
        schema,
        descriptor,
        kind,
    })
}

/// Parses and proves transform compatibility with `traits`.
fn parse_transform(
    transform: ProxyTransform,
    traits: &[ProxyTrait],
) -> HelpersResult<ParsedTransform> {
    match transform {
        ProxyTransform::None => Ok(ParsedTransform::None),
        ProxyTransform::Invert => {
            for spec in traits {
                if !matches!(spec.kind, TraitKind::Boolean { .. }) {
                    return Err(HelpersError::Config(format!(
                        "invert transform is only valid for boolean traits, not '{}'",
                        spec.schema
                    )));
                }
            }
            Ok(ParsedTransform::Invert)
        }
        ProxyTransform::Linear { scale, offset } => {
            if !scale.is_finite() {
                return Err(HelpersError::NotFinite { field: "scale" });
            }
            if scale == 0.0 {
                return Err(HelpersError::Config(
                    "linear transform scale must be non-zero".to_owned(),
                ));
            }
            if !offset.is_finite() {
                return Err(HelpersError::NotFinite { field: "offset" });
            }
            for spec in traits {
                if !matches!(spec.kind, TraitKind::NumericSensor { .. }) {
                    return Err(HelpersError::Config(format!(
                        "linear transform is only valid for numeric sensor traits, not '{}'",
                        spec.schema
                    )));
                }
            }
            Ok(ParsedTransform::Linear { scale, offset })
        }
    }
}

/// Normalizes `-0.0` to `0.0` so negative zero never leaks into payloads or comparisons.
fn normalise_zero(value: f64) -> f64 {
    if value == 0.0 {
        0.0
    } else {
        value
    }
}

/// Scales one numeric reading with optional schema bounds, returning `None` if non-finite.
fn scale_numeric(
    raw: f64,
    scale: f64,
    offset: f64,
    min: Option<f64>,
    max: Option<f64>,
) -> Option<f64> {
    if !raw.is_finite() {
        return None;
    }
    let mut out = raw * scale + offset;
    if !out.is_finite() {
        return None;
    }
    if let Some(lo) = min {
        out = out.max(lo);
    }
    if let Some(hi) = max {
        out = out.min(hi);
    }
    Some(normalise_zero(out))
}

/// Applies a validated [`ParsedTransform`] to a source Fact payload for `trait_spec`.
///
/// Returns `None` when an untrusted payload does not carry a usable field for the transform.
pub fn apply_fact_transform(
    trait_spec: &ProxyTrait,
    transform: ParsedTransform,
    payload: &Value,
) -> Option<Value> {
    match transform {
        ParsedTransform::None => Some(payload.clone()),
        ParsedTransform::Invert => {
            let TraitKind::Boolean {
                field,
                complement_field,
                ..
            } = trait_spec.kind
            else {
                return None;
            };
            let mut map = payload.as_object()?.clone();
            let raw = map.get(field).and_then(Value::as_bool)?;
            map.insert(field.to_owned(), Value::Bool(!raw));
            if let Some(comp) = complement_field {
                if let Some(comp_val) = map.get(comp).and_then(Value::as_bool) {
                    map.insert(comp.to_owned(), Value::Bool(!comp_val));
                }
            }
            Some(Value::Object(map))
        }
        ParsedTransform::Linear { scale, offset } => {
            let TraitKind::NumericSensor {
                field,
                mirror_field,
                min,
                max,
            } = trait_spec.kind
            else {
                return None;
            };
            let mut map = payload.as_object()?.clone();
            let mut transformed_any = false;
            if let Some(raw) = map.get(field).and_then(Value::as_f64) {
                let scaled = scale_numeric(raw, scale, offset, min, max)?;
                map.insert(field.to_owned(), Value::from(scaled));
                transformed_any = true;
            }
            if let Some(mirror) = mirror_field {
                if let Some(raw) = map.get(mirror).and_then(Value::as_f64) {
                    let scaled = scale_numeric(raw, scale, offset, min, max)?;
                    map.insert(mirror.to_owned(), Value::from(scaled));
                    transformed_any = true;
                }
            }
            if transformed_any {
                Some(Value::Object(map))
            } else {
                None
            }
        }
    }
}

/// Validates and transforms an incoming Request payload before forwarding to the target.
fn apply_request_transform(
    trait_spec: &ProxyTrait,
    transform: ParsedTransform,
    payload: &Value,
) -> HelpersResult<Value> {
    if trait_spec.schema == sdk_schemas::switch() {
        let on = payload.get("on").and_then(Value::as_bool).ok_or_else(|| {
            HelpersError::Invalid("switch@1 request requires a boolean 'on'".to_owned())
        })?;
        let target_on = match transform {
            ParsedTransform::Invert => !on,
            ParsedTransform::None | ParsedTransform::Linear { .. } => on,
        };
        return Ok(json!({ "on": target_on }));
    }
    if trait_spec.schema == sdk_schemas::brightness() {
        let level = payload
            .get("level")
            .and_then(Value::as_f64)
            .ok_or_else(|| {
                HelpersError::Invalid("brightness@1 request requires a numeric 'level'".to_owned())
            })?;
        if !level.is_finite() {
            return Err(HelpersError::NotFinite { field: "level" });
        }
        let level = normalise_zero(level);
        if !(0.0..=1.0).contains(&level) {
            return Err(HelpersError::OutOfRange {
                field: "level",
                value: level,
                min: 0.0,
                max: 1.0,
            });
        }
        return Ok(json!({ "level": level }));
    }
    if trait_spec.schema == sdk_schemas::outlet() && transform == ParsedTransform::Invert {
        let mut map = payload
            .as_object()
            .cloned()
            .ok_or_else(|| HelpersError::Invalid("outlet@1 request must be an object".to_owned()))?;
        if let Some(on) = map.get("on").and_then(Value::as_bool) {
            map.insert("on".to_owned(), Value::Bool(!on));
        }
        return Ok(Value::Object(map));
    }
    Ok(payload.clone())
}

/// Live helper dependency graph shared across all proxies so `helper.proxy.repoint@1` can reject
/// any runtime repoint that would introduce a cycle.
#[derive(Debug, Clone, Default)]
pub struct DependencyGraph {
    nodes: BTreeSet<String>,
    edges: HashMap<String, Vec<String>>,
}

impl DependencyGraph {
    /// Builds the initial dependency graph from a validated [`HelpersConfig`].
    pub fn from_config(config: &HelpersConfig) -> Self {
        let nodes: BTreeSet<String> = config
            .helper_paths()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let mut edges: HashMap<String, Vec<String>> = HashMap::new();

        for group in &config.groups {
            edges.insert(
                group.path.clone(),
                group
                    .members
                    .iter()
                    .map(|m| m.path.clone())
                    .filter(|p| nodes.contains(p))
                    .collect(),
            );
        }
        for sensor in &config.aggregate_sensors {
            edges.insert(
                sensor.path.clone(),
                sensor
                    .sources
                    .iter()
                    .map(|s| s.path.clone())
                    .filter(|p| nodes.contains(p))
                    .collect(),
            );
        }
        for meter in &config.utility_meters {
            let deps = if nodes.contains(&meter.source_path) {
                vec![meter.source_path.clone()]
            } else {
                Vec::new()
            };
            edges.insert(meter.path.clone(), deps);
        }
        for proxy in &config.proxies {
            let mut deps = Vec::new();
            if nodes.contains(&proxy.target) {
                deps.push(proxy.target.clone());
            }
            if let Some(fb) = &proxy.fallback {
                if nodes.contains(fb) {
                    deps.push(fb.clone());
                }
            }
            edges.insert(proxy.path.clone(), deps);
        }

        Self { nodes, edges }
    }

    /// Tentatively updates `proxy_path`'s edges to `[new_target, new_fallback?]` and commits the
    /// update only if the resulting graph remains acyclic.
    pub fn try_repoint(
        &mut self,
        proxy_path: &str,
        new_target: &str,
        new_fallback: Option<&str>,
    ) -> HelpersResult<()> {
        if new_target == proxy_path {
            return Err(HelpersError::GroupCycle(format!(
                "proxy '{proxy_path}' cannot target itself"
            )));
        }
        if new_fallback == Some(proxy_path) {
            return Err(HelpersError::GroupCycle(format!(
                "proxy '{proxy_path}' cannot use itself as fallback"
            )));
        }

        let mut candidate = Vec::new();
        if self.nodes.contains(new_target) {
            candidate.push(new_target.to_owned());
        }
        if let Some(fb) = new_fallback {
            if self.nodes.contains(fb) {
                candidate.push(fb.to_owned());
            }
        }

        let previous = self.edges.insert(proxy_path.to_owned(), candidate);
        if let Err(err) = self.check_acyclic() {
            match previous {
                Some(old) => {
                    self.edges.insert(proxy_path.to_owned(), old);
                }
                None => {
                    self.edges.remove(proxy_path);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    fn check_acyclic(&self) -> HelpersResult<()> {
        let mut state: HashMap<&str, u8> = HashMap::new();
        for start in &self.nodes {
            let start = start.as_str();
            if state.get(start).copied().unwrap_or(0) != 0 {
                continue;
            }
            let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
            state.insert(start, 1);
            while let Some((node, idx)) = stack.last_mut() {
                let node = *node;
                let neighbours = self.edges.get(node).map(Vec::as_slice).unwrap_or(&[]);
                if *idx >= neighbours.len() {
                    state.insert(node, 2);
                    stack.pop();
                    continue;
                }
                let next = neighbours[*idx].as_str();
                *idx += 1;
                match state.get(next).copied().unwrap_or(0) {
                    1 => {
                        return Err(HelpersError::GroupCycle(format!(
                            "helper '{start}' reaches itself through '{next}'"
                        )));
                    }
                    0 => {
                        state.insert(next, 1);
                        stack.push((next, 0));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

/// Which source slot of a proxy an event belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceRole {
    Primary,
    Fallback,
}

/// Cached runtime observations for one source (either primary or fallback).
#[derive(Debug, Clone)]
struct SourceSlot {
    path: Path,
    thing_id: Option<ThingId>,
    availability: SourceAvailability,
    latest_facts: BTreeMap<SchemaName, Value>,
}

impl SourceSlot {
    fn new(path: Path) -> Self {
        Self {
            path,
            thing_id: None,
            availability: SourceAvailability::Unknown,
            latest_facts: BTreeMap::new(),
        }
    }
}

/// Shared mutable runtime state for one proxy Thing.
#[derive(Debug)]
struct ProxyState {
    primary: SourceSlot,
    fallback: Option<SourceSlot>,
    last_emitted_facts: BTreeMap<SchemaName, Value>,
    last_emitted_availability: Option<&'static str>,
}

impl ProxyState {
    fn new(target: Path, fallback: Option<Path>) -> Self {
        Self {
            primary: SourceSlot::new(target),
            fallback: fallback.map(SourceSlot::new),
            last_emitted_facts: BTreeMap::new(),
            last_emitted_availability: None,
        }
    }

    fn slot(&self, role: SourceRole) -> Option<&SourceSlot> {
        match role {
            SourceRole::Primary => Some(&self.primary),
            SourceRole::Fallback => self.fallback.as_ref(),
        }
    }

    fn slot_mut(&mut self, role: SourceRole) -> Option<&mut SourceSlot> {
        match role {
            SourceRole::Primary => Some(&mut self.primary),
            SourceRole::Fallback => self.fallback.as_mut(),
        }
    }

    /// Returns which source is currently active, or `None` when every configured source is down
    /// or stale.
    fn active_role(&self) -> Option<SourceRole> {
        if self.primary.availability.is_healthy() {
            return Some(SourceRole::Primary);
        }
        if self
            .fallback
            .as_ref()
            .is_some_and(|fb| fb.availability.is_healthy())
        {
            return Some(SourceRole::Fallback);
        }
        None
    }

    /// Computes the proxy's effective `availability@1` status string, if one should be reported.
    fn effective_availability(&self) -> Option<&'static str> {
        match &self.fallback {
            None => match self.primary.availability {
                SourceAvailability::Unknown if self.last_emitted_availability.is_some() => {
                    Some("up")
                }
                other => other.as_status_str(),
            },
            Some(fb) => {
                if self.primary.availability.is_healthy() {
                    if self.primary.availability == SourceAvailability::Up
                        || self.last_emitted_availability.is_some()
                    {
                        Some("up")
                    } else {
                        None
                    }
                } else if fb.availability.is_healthy() {
                    Some("up")
                } else if self.primary.availability == SourceAvailability::Down
                    && fb.availability == SourceAvailability::Down
                {
                    Some("down")
                } else {
                    Some("stale")
                }
            }
        }
    }

    /// Returns the `(SourceRole, Path, Option<ThingId>)` to receive forwarded commands.
    fn command_target(&self) -> (SourceRole, Path, Option<ThingId>) {
        if self.active_role() == Some(SourceRole::Fallback) {
            if let Some(fb) = &self.fallback {
                return (SourceRole::Fallback, fb.path.clone(), fb.thing_id);
            }
        }
        (
            SourceRole::Primary,
            self.primary.path.clone(),
            self.primary.thing_id,
        )
    }
}

/// Emits one transformed trait Fact if it is non-retained or differs from `last_emitted_facts`,
/// recording `last_emitted_facts` only after the emit succeeds.
fn emit_trait_fact(
    guard: &mut ProxyState,
    thing: &ThingHandle,
    trigger: &Event,
    trait_spec: &ProxyTrait,
    transform: ParsedTransform,
    raw_payload: &Value,
) {
    let Some(transformed) = apply_fact_transform(trait_spec, transform, raw_payload) else {
        tracing::warn!(
            proxy = %thing.path(),
            schema = %trait_spec.schema,
            "Proxy could not apply transform to source reading"
        );
        return;
    };

    if trait_spec.is_retained()
        && guard.last_emitted_facts.get(&trait_spec.schema) == Some(&transformed)
    {
        return;
    }

    match thing.emit_caused_by(trigger, trait_spec.schema.clone(), transformed.clone()) {
        Ok(_) => {
            if trait_spec.is_retained() {
                guard
                    .last_emitted_facts
                    .insert(trait_spec.schema.clone(), transformed);
            }
        }
        Err(err) => {
            tracing::warn!(
                proxy = %thing.path(),
                schema = %trait_spec.schema,
                error = %err,
                "Could not publish mirrored proxy reading"
            );
        }
    }
}

/// Emits `availability@1` if the effective availability changed, recording only on success.
fn emit_availability_if_changed(guard: &mut ProxyState, thing: &ThingHandle, trigger: &Event) {
    let Some(status) = guard.effective_availability() else {
        return;
    };
    if guard.last_emitted_availability == Some(status) {
        return;
    }
    match thing.emit_caused_by(trigger, sdk_schemas::availability(), json!({ "status": status })) {
        Ok(_) => {
            guard.last_emitted_availability = Some(status);
        }
        Err(err) => {
            tracing::warn!(
                proxy = %thing.path(),
                error = %err,
                "Could not publish proxy availability"
            );
        }
    }
}

/// Handles one observed Fact from `role` (`Primary` or `Fallback`) under the proxy's mutex.
fn handle_observed_fact(
    state: &Mutex<ProxyState>,
    thing: &ThingHandle,
    traits: &[ProxyTrait],
    transform: ParsedTransform,
    role: SourceRole,
    expected_path: &Path,
    event: &Event,
) {
    let mut guard = state.lock();
    // Ignore stale deliveries from a source that was just repointed away.
    let matches_slot = guard.slot(role).is_some_and(|s| s.path == *expected_path);
    if !matches_slot {
        return;
    }

    if let Some(slot) = guard.slot_mut(role) {
        slot.thing_id = Some(event.thing_id);
    }

    if event.schema == sdk_schemas::availability() {
        let Some(avail) = SourceAvailability::parse_payload(&event.payload) else {
            return;
        };
        let previous_active = guard.active_role();
        if let Some(slot) = guard.slot_mut(role) {
            slot.availability = avail;
        }
        let next_active = guard.active_role();

        emit_availability_if_changed(&mut guard, thing, event);

        // If the active source changed (e.g. primary went stale -> fallback, or primary returned
        // up -> primary), immediately emit all cached readings of the newly active source!
        if next_active != previous_active {
            if let Some(active) = next_active {
                let cached: Vec<(SchemaName, Value)> = guard
                    .slot(active)
                    .map(|slot| {
                        slot.latest_facts
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect()
                    })
                    .unwrap_or_default();
                for (schema, raw) in cached {
                    if let Some(trait_spec) = traits.iter().find(|t| t.schema == schema) {
                        emit_trait_fact(&mut guard, thing, event, trait_spec, transform, &raw);
                    }
                }
            }
        }
        return;
    }

    let Some(trait_spec) = traits.iter().find(|t| t.schema == event.schema) else {
        return;
    };

    if trait_spec.is_retained() {
        if let Some(slot) = guard.slot_mut(role) {
            slot.latest_facts
                .insert(event.schema.clone(), event.payload.clone());
        }
    }

    if guard.active_role() == Some(role) {
        emit_trait_fact(
            &mut guard,
            thing,
            event,
            trait_spec,
            transform,
            &event.payload,
        );
    }
}

/// Supervises observer subscriptions for one proxy, rebuilding them atomically on every live
/// `helper.proxy.repoint@1`.
async fn run_proxy_observers(
    rt: AdapterRuntime<()>,
    state: Arc<Mutex<ProxyState>>,
    proxy_path: Path,
    traits: Arc<Vec<ProxyTrait>>,
    transform: ParsedTransform,
    mut repoint_rx: Option<watch::Receiver<u64>>,
    applied_tx: Option<watch::Sender<u64>>,
) -> SdkResult<()> {
    let Some(thing) = rt.thing(proxy_path.as_str()) else {
        tracing::error!(
            proxy = %proxy_path,
            "A proxy is not set up in the hub, so it does not follow its target"
        );
        return Ok(());
    };
    let mut shutdown = rt.shutdown();

    loop {
        if rt.is_shutdown() {
            break;
        }

        let gen = repoint_rx
            .as_mut()
            .map(|rx| *rx.borrow_and_update())
            .unwrap_or(0);
        let (primary_path, fallback_path) = {
            let guard = state.lock();
            (
                guard.primary.path.clone(),
                guard.fallback.as_ref().map(|fb| fb.path.clone()),
            )
        };

        let mut sources: Vec<(SourceRole, Path)> = vec![(SourceRole::Primary, primary_path)];
        if let Some(fb) = fallback_path {
            sources.push((SourceRole::Fallback, fb));
        }

        // Open every subscription synchronously BEFORE acknowledging `gen`, so callers of
        // `helper.proxy.repoint@1` are guaranteed the new observer routes are live before their
        // Response arrives.
        let mut subscriptions = Vec::new();
        for (role, src_path) in sources {
            let mut schemas_to_watch: Vec<SchemaName> =
                traits.iter().map(|t| t.schema.clone()).collect();
            schemas_to_watch.push(sdk_schemas::availability());
            for schema in schemas_to_watch {
                match rt.subscribe_observer(
                    src_path.as_str(),
                    SchemaPattern::Exact(schema.clone()),
                    DeliveryClass::Latest {
                        capacity: OBSERVER_CAPACITY,
                    },
                ) {
                    Ok(sub) => subscriptions.push((role, src_path.clone(), sub)),
                    Err(err) => {
                        tracing::warn!(
                            proxy = %proxy_path,
                            source = %src_path,
                            schema = %schema,
                            error = %err,
                            "Could not subscribe proxy observer"
                        );
                    }
                }
            }
        }

        if let Some(tx) = &applied_tx {
            let _ = tx.send(gen);
        }

        let mut tasks: JoinSet<()> = JoinSet::new();
        for (role, src_path, sub) in subscriptions {
            let state = Arc::clone(&state);
            let thing = thing.clone();
            let traits = Arc::clone(&traits);
            tasks.spawn(async move {
                while let Some(delivery) = sub.recv().await {
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                    if delivery.event.kind != EventKind::Fact {
                        continue;
                    }
                    handle_observed_fact(
                        &state,
                        &thing,
                        &traits,
                        transform,
                        role,
                        &src_path,
                        &delivery.event,
                    );
                }
            });
        }

        match &mut repoint_rx {
            Some(rx) => {
                tokio::select! {
                    changed = shutdown.changed() => {
                        let _ = changed;
                        tasks.abort_all();
                        while tasks.join_next().await.is_some() {}
                        break;
                    }
                    changed = rx.changed() => {
                        tasks.abort_all();
                        while tasks.join_next().await.is_some() {}
                        if changed.is_err() {
                            break;
                        }
                    }
                }
            }
            None => {
                let _ = shutdown.changed().await;
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                break;
            }
        }
    }

    Ok(())
}

/// Opens a short-lived capability session to resolve a target ThingId on demand.
fn open_resolver(ctx: &AdapterContext) -> Option<PrincipalSession> {
    let token = ctx
        .mint_stream_token(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Any,
            30,
        )
        .ok()?;
    ctx.open_session(&token).ok()
}

/// Computes a bounded deadline for a forwarded proxy Request from the caller's deadline.
fn proxy_deadline_ms(event: &Event) -> u64 {
    let incoming = match event.kind {
        EventKind::Request { deadline_ms, .. } => deadline_ms,
        _ => 0,
    };
    let bounded = if incoming > 0 {
        incoming.min(MAX_FANOUT_DEADLINE_MS)
    } else {
        MAX_FANOUT_DEADLINE_MS
    };
    let capped = bounded.min(totem_adapter_sdk::totem_core::MAX_REQUEST_DEADLINE_MS);
    if capped == 0 {
        1
    } else {
        capped
    }
}

/// Builds a constrained deputy `Request` grant carrying `deny_tainted_llm` and `max_hops`.
fn proxy_request_grant(schema: SchemaName) -> Grant {
    Grant::new(
        PrincipalId::root(),
        BusAction::Request,
        GrantTarget::PathGlob(PathGlob::any()),
        SchemaPattern::Exact(schema),
        GrantEffect::Allow,
        PrincipalId::root(),
    )
    .with_constraints(GrantConstraints {
        deny_tainted_llm: true,
        max_hops: Some(MAX_PROXY_HOPS),
        ..Default::default()
    })
}

/// Translates a target's reply (Response or Rejection) back to the proxy's caller.
fn translate_reply(
    reply: &Event,
    trait_spec: &ProxyTrait,
    transform: ParsedTransform,
) -> SdkResult<HandlerResponse> {
    match &reply.kind {
        EventKind::Response { .. } => {
            if reply.schema == sdk_schemas::adapter_error() {
                let code = reply
                    .payload
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("target_error");
                let message = reply
                    .payload
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("proxy target returned an error");
                return Err(SdkError::handler(code, message));
            }
            let payload = apply_fact_transform(trait_spec, transform, &reply.payload)
                .unwrap_or_else(|| reply.payload.clone());
            Ok(HandlerResponse::json(payload))
        }
        EventKind::Rejection { reason, .. } => {
            let (code, message) = match reason {
                RejectionReason::NoRoute => {
                    ("no_route", "no route to proxy target".to_owned())
                }
                RejectionReason::Denied { detail } => ("denied", detail.clone()),
                RejectionReason::Timeout => ("timeout", "proxy target timed out".to_owned()),
                RejectionReason::LoopDetected { detail } => ("loop_detected", detail.clone()),
                RejectionReason::RateLimited { retry_after_ms } => (
                    "rate_limited",
                    format!("rate limited, retry after {retry_after_ms} ms"),
                ),
            };
            Err(SdkError::handler(code, message))
        }
        EventKind::Fact | EventKind::Request { .. } => Err(SdkError::handler(
            "unexpected_reply",
            "proxy target did not return a response",
        )),
    }
}

/// Forwards a validated command Request to the currently active target strictly via
/// `ctx.request_for_caller(...)` without ever emitting optimistic state.
async fn forward_to_active_target(
    req: RequestContext<()>,
    state: Arc<Mutex<ProxyState>>,
    trait_spec: ProxyTrait,
    transform: ParsedTransform,
    forward_payload: Value,
) -> SdkResult<HandlerResponse> {
    let ctx = req.runtime.ctx().clone();
    let principal = req.runtime.principal().clone();
    let origin = ctx.manifest().principal_kind.origin();
    let deadline_ms = proxy_deadline_ms(&req.event);

    let (role, target_path, maybe_thing_id) = {
        let guard = state.lock();
        guard.command_target()
    };

    let thing_id = match maybe_thing_id {
        Some(id) => id,
        None => {
            let resolved = open_resolver(&ctx).and_then(|s| s.resolve_path(&target_path));
            let Some(id) = resolved else {
                return Err(SdkError::handler(
                    "not_mounted",
                    format!("proxy target '{}' is not mounted", target_path),
                ));
            };
            let mut guard = state.lock();
            if let Some(slot) = guard.slot_mut(role) {
                if slot.path == target_path {
                    slot.thing_id = Some(id);
                }
            }
            id
        }
    };

    let mut forwarded = Event::derived_from(
        &req.event,
        thing_id,
        target_path,
        trait_spec.schema.clone(),
        forward_payload,
        EventKind::Request {
            correlation_id: CorrelationId::mint(),
            deadline_ms,
        },
        principal,
        origin,
    );
    let clamped_hops = forwarded.causality.hop_count.min(MAX_PROXY_HOPS);
    if clamped_hops != forwarded.causality.hop_count {
        let mut causality = forwarded.causality.clone();
        causality.hop_count = clamped_hops;
        forwarded = forwarded.with_causality(causality);
    }

    // Strict zero-laundering forwarding: evaluated as the caller's own Request (decisions 0008
    // and 0010), preserving principal, causality, hop budget, and assistant-taint.
    let reply = ctx.request_for_caller(forwarded).await?;
    translate_reply(&reply, &trait_spec, transform)
}

/// Handles a live `helper.proxy.repoint@1` Request, requiring clean owner authority and
/// atomically checking acyclicity, committing slots, updating availability, and advancing the
/// observer generation under a fixed `dep_graph -> state` lock order.
async fn handle_repoint(
    req: RequestContext<()>,
    proxy_path: Path,
    state: Arc<Mutex<ProxyState>>,
    dep_graph: Arc<Mutex<DependencyGraph>>,
    repoint_tx: watch::Sender<u64>,
    mut applied_rx: watch::Receiver<u64>,
    payload: schemas::ProxyRepointRequest,
) -> SdkResult<HandlerResponse> {
    if !req.runtime.ctx().acts_as_owner(req.emitter()) {
        return Err(SdkError::handler(
            "denied",
            "only an owner may repoint a proxy helper",
        ));
    }
    if req.event.provenance.llm_derived || req.event.provenance.origin == Origin::LlmDerived {
        return Err(SdkError::handler(
            "denied",
            "assistant-derived requests may not repoint a proxy helper",
        ));
    }

    let new_target = parse_path(&payload.target).map_err(SdkError::from)?;
    let requested_fallback = match &payload.fallback {
        Some(raw) => Some(parse_path(raw).map_err(SdkError::from)?),
        None => None,
    };

    let thing = req.runtime.thing(proxy_path.as_str());

    // Hold dep_graph then state together (fixed lock order; state never acquires dep_graph) so
    // concurrent repoints cannot desynchronize the dependency graph, slot state, or generation.
    let (effective_fallback, next_gen) = {
        let mut graph = dep_graph.lock();
        let mut guard = state.lock();

        // Determine effective fallback (keep existing when omitted).
        let effective_fallback = match requested_fallback {
            Some(fb) => Some(fb),
            None => guard.fallback.as_ref().map(|s| s.path.clone()),
        };

        if new_target == proxy_path {
            return Err(HelpersError::GroupCycle(format!(
                "proxy '{}' cannot target itself",
                proxy_path
            ))
            .into());
        }
        if effective_fallback.as_ref() == Some(&proxy_path) {
            return Err(HelpersError::GroupCycle(format!(
                "proxy '{}' cannot use itself as fallback",
                proxy_path
            ))
            .into());
        }
        if effective_fallback.as_ref() == Some(&new_target) {
            return Err(HelpersError::Config(format!(
                "proxy '{}' fallback cannot equal target '{}'",
                proxy_path, new_target
            ))
            .into());
        }

        graph
            .try_repoint(
                proxy_path.as_str(),
                new_target.as_str(),
                effective_fallback.as_ref().map(Path::as_str),
            )
            .map_err(SdkError::from)?;

        if guard.primary.path != new_target {
            guard.primary = SourceSlot::new(new_target.clone());
        }
        match &effective_fallback {
            Some(fb) => {
                let changed = guard.fallback.as_ref().is_none_or(|s| s.path != *fb);
                if changed {
                    guard.fallback = Some(SourceSlot::new(fb.clone()));
                }
            }
            None => {
                guard.fallback = None;
            }
        }

        if let Some(thing) = &thing {
            emit_availability_if_changed(&mut guard, thing, &req.event);
        }

        let next_gen = repoint_tx.borrow().saturating_add(1);
        let _ = repoint_tx.send(next_gen);

        (effective_fallback, next_gen)
    };

    // Wait outside both locks until the observer supervisor has subscribed to the new routes.
    let mut shutdown = req.runtime.shutdown();
    tokio::select! {
        _ = applied_rx.wait_for(|&g| g >= next_gen) => {}
        _ = shutdown.changed() => {}
    }

    let mut response = Map::new();
    response.insert("ok".to_owned(), Value::Bool(true));
    response.insert("path".to_owned(), Value::String(proxy_path.as_str().to_owned()));
    response.insert("target".to_owned(), Value::String(new_target.as_str().to_owned()));
    if let Some(fb) = effective_fallback {
        response.insert("fallback".to_owned(), Value::String(fb.as_str().to_owned()));
    }
    Ok(HandlerResponse::json(Value::Object(response)))
}

/// Installs one parsed proxy onto `builder`, sharing `dep_graph` for live repoint cycle checks.
///
/// # Errors
///
/// Returns [`SdkError`] if mounting, grant installation, or handler registration fails.
pub fn install_with_graph(
    mut builder: AdapterAppBuilder,
    parsed: &ParsedProxy,
    dep_graph: Arc<Mutex<DependencyGraph>>,
) -> SdkResult<AdapterAppBuilder> {
    let has_switch = parsed.traits.iter().any(|t| t.schema == sdk_schemas::switch());

    let mut emitted: Vec<SchemaName> = parsed.traits.iter().map(|t| t.schema.clone()).collect();
    emitted.push(sdk_schemas::availability());
    if parsed.name.is_some() {
        emitted.push(names::name());
    }

    let mut accepted: Vec<SchemaName> = Vec::new();
    if !parsed.read_only {
        for trait_spec in &parsed.traits {
            if trait_spec.is_commandable() {
                accepted.push(trait_spec.schema.clone());
            }
        }
        if has_switch {
            accepted.push(schemas::switch_toggle_request());
        }
        accepted.push(schemas::helper_proxy_repoint());
    }

    builder = builder.mount_thing(parsed.path.as_str(), emitted, accepted)?;

    // Observe proxied traits and availability@1 on any configured or live-repointed target.
    for trait_spec in &parsed.traits {
        builder = builder.allow_receive("/**", SchemaPattern::Exact(trait_spec.schema.clone()))?;
    }
    builder = builder.allow_receive("/**", SchemaPattern::Exact(sdk_schemas::availability()))?;

    // Constrained Request grants (and adapter.error@1 Receive) only when writable and commandable.
    if !parsed.read_only {
        let mut any_commandable = false;
        for trait_spec in &parsed.traits {
            if trait_spec.is_commandable() {
                any_commandable = true;
                builder = builder.grant(proxy_request_grant(trait_spec.schema.clone()));
            }
        }
        if any_commandable {
            builder =
                builder.allow_receive("/**", SchemaPattern::Exact(sdk_schemas::adapter_error()))?;
        }
    }

    // Publish display name@1 if configured.
    if let Some(display_name) = parsed.name.clone() {
        let init_path = parsed.path.clone();
        builder = builder.on_init(move |rt: AdapterRuntime<()>| {
            let path = init_path.clone();
            let display_name = display_name.clone();
            async move {
                if let Some(thing) = rt.thing(path.as_str()) {
                    names::publish(&thing, &display_name)?;
                }
                Ok(())
            }
        });
    }

    let state = Arc::new(Mutex::new(ProxyState::new(
        parsed.target.clone(),
        parsed.fallback.clone(),
    )));
    let traits_arc = Arc::new(parsed.traits.clone());
    let transform = parsed.transform;
    let repoint_channels = if parsed.read_only {
        None
    } else {
        Some((watch::channel(0_u64), watch::channel(0_u64)))
    };

    // Observer runner task.
    {
        let run_state = Arc::clone(&state);
        let run_path = parsed.path.clone();
        let run_traits = Arc::clone(&traits_arc);
        let run_repoint_rx = repoint_channels.as_ref().map(|((_, rx), _)| rx.clone());
        let run_applied_tx = repoint_channels.as_ref().map(|(_, (tx, _))| tx.clone());
        builder = builder.on_run(move |rt: AdapterRuntime<()>| {
            let state = Arc::clone(&run_state);
            let path = run_path.clone();
            let traits = Arc::clone(&run_traits);
            let repoint_rx = run_repoint_rx.clone();
            let applied_tx = run_applied_tx.clone();
            async move {
                run_proxy_observers(rt, state, path, traits, transform, repoint_rx, applied_tx)
                    .await
            }
        });
    }

    // Request handlers (installed ONLY when `read_only == false`).
    if !parsed.read_only {
        for trait_spec in &parsed.traits {
            if !trait_spec.is_commandable() {
                continue;
            }
            let h_state = Arc::clone(&state);
            let h_trait = trait_spec.clone();
            builder = builder.on_request_json(
                parsed.path.as_str(),
                SchemaPattern::Exact(trait_spec.schema.clone()),
                move |req: RequestContext<()>| {
                    let state = Arc::clone(&h_state);
                    let trait_spec = h_trait.clone();
                    async move {
                        let forward_payload =
                            apply_request_transform(&trait_spec, transform, req.payload())
                                .map_err(SdkError::from)?;
                        forward_to_active_target(req, state, trait_spec, transform, forward_payload)
                            .await
                    }
                },
            )?;
        }

        if has_switch {
            if let Some(switch_trait) = parsed
                .traits
                .iter()
                .find(|t| t.schema == sdk_schemas::switch())
                .cloned()
            {
                let t_state = Arc::clone(&state);
                builder = builder.on_request::<schemas::SwitchToggleRequest, _, _>(
                    parsed.path.as_str(),
                    schemas::switch_toggle_request(),
                    move |req: RequestContext<()>, _payload: schemas::SwitchToggleRequest| {
                        let state = Arc::clone(&t_state);
                        let switch_trait = switch_trait.clone();
                        async move {
                            let raw_on = {
                                let guard = state.lock();
                                let active = guard.active_role().unwrap_or(SourceRole::Primary);
                                guard
                                    .slot(active)
                                    .and_then(|slot| slot.latest_facts.get(&sdk_schemas::switch()))
                                    .and_then(|v| v.get("on"))
                                    .and_then(Value::as_bool)
                            };
                            let Some(current_raw) = raw_on else {
                                return Err(HelpersError::InvalidTransition(
                                    "cannot toggle switch proxy before target reports switch@1"
                                        .to_owned(),
                                )
                                .into());
                            };
                            // Flipping raw target state is self-inverse even under `Invert`.
                            let forward_payload = json!({ "on": !current_raw });
                            forward_to_active_target(
                                req,
                                state,
                                switch_trait,
                                transform,
                                forward_payload,
                            )
                            .await
                        }
                    },
                )?;
            }
        }

        // Live repoint handler (`helper.proxy.repoint@1`).
        if let Some(((repoint_tx, _), (_, applied_rx))) = repoint_channels {
            let r_path = parsed.path.clone();
            let r_state = Arc::clone(&state);
            builder = builder.on_request::<schemas::ProxyRepointRequest, _, _>(
                parsed.path.as_str(),
                schemas::helper_proxy_repoint(),
                move |req: RequestContext<()>, payload: schemas::ProxyRepointRequest| {
                    let proxy_path = r_path.clone();
                    let state = Arc::clone(&r_state);
                    let dep_graph = Arc::clone(&dep_graph);
                    let repoint_tx = repoint_tx.clone();
                    let applied_rx = applied_rx.clone();
                    async move {
                        handle_repoint(
                            req,
                            proxy_path,
                            state,
                            dep_graph,
                            repoint_tx,
                            applied_rx,
                            payload,
                        )
                        .await
                    }
                },
            )?;
        }
    }

    Ok(builder)
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_sdk::totem_core::SafetyClass;

    #[test]
    fn critical_traits_keep_sdk_safety_class() {
        for name in ["lock@1", "cover@1", "valve@1", "security_system@1"] {
            let parsed = ProxyConfig::new("/helpers/crit", "/devices/crit", [name])
                .parse()
                .expect("critical proxy parses");
            assert_eq!(
                parsed.traits[0].schema_descriptor().safety,
                SafetyClass::Critical,
                "{name} must keep SafetyClass::Critical"
            );
        }
        let blind = ProxyConfig::new("/helpers/b", "/devices/b", ["blind@1"])
            .parse()
            .expect("blind proxy parses");
        assert!(matches!(blind.traits[0].kind, TraitKind::Protected { .. }));
    }

    #[test]
    fn linear_transform_scales_offsets_and_clamps_bounded_sensors() {
        let temp = parse_proxy_trait("temperature@1").unwrap();
        let transform = ParsedTransform::Linear {
            scale: 1.0,
            offset: -0.5,
        };
        let out = apply_fact_transform(&temp, transform, &json!({ "celsius": 21.5, "unit": "C" }))
            .unwrap();
        assert_eq!(out["celsius"], json!(21.0));
        assert_eq!(out["unit"], json!("C"));

        let humidity = parse_proxy_trait("humidity@1").unwrap();
        let clamped_low = apply_fact_transform(
            &humidity,
            ParsedTransform::Linear {
                scale: 1.0,
                offset: -5.0,
            },
            &json!({ "percent": 2.0 }),
        )
        .unwrap();
        assert_eq!(clamped_low["percent"], json!(0.0));

        let clamped_high = apply_fact_transform(
            &humidity,
            ParsedTransform::Linear {
                scale: 1.0,
                offset: 10.0,
            },
            &json!({ "percent": 95.0 }),
        )
        .unwrap();
        assert_eq!(clamped_high["percent"], json!(100.0));
    }

    #[test]
    fn invert_transform_flips_contact_and_switch_fields() {
        let contact = parse_proxy_trait("contact@1").unwrap();
        let out = apply_fact_transform(
            &contact,
            ParsedTransform::Invert,
            &json!({ "open": true, "contact": false }),
        )
        .unwrap();
        assert_eq!(out, json!({ "open": false, "contact": true }));

        let switch_trait = parse_proxy_trait("switch@1").unwrap();
        let req = apply_request_transform(
            &switch_trait,
            ParsedTransform::Invert,
            &json!({ "on": true }),
        )
        .unwrap();
        assert_eq!(req, json!({ "on": false }));
    }

    #[test]
    fn availability_parser_handles_standard_and_mqtt_words() {
        assert_eq!(
            SourceAvailability::parse_payload(&json!({ "status": "up" })),
            Some(SourceAvailability::Up)
        );
        assert_eq!(
            SourceAvailability::parse_payload(&json!({ "status": "online" })),
            Some(SourceAvailability::Up)
        );
        assert_eq!(
            SourceAvailability::parse_payload(&json!({ "status": "stale" })),
            Some(SourceAvailability::Stale)
        );
        assert_eq!(
            SourceAvailability::parse_payload(&json!({ "status": "down" })),
            Some(SourceAvailability::Down)
        );
        assert_eq!(
            SourceAvailability::parse_payload(&json!({ "status": "offline" })),
            Some(SourceAvailability::Down)
        );
        assert_eq!(
            SourceAvailability::parse_payload(&json!({ "status": "mystery" })),
            None
        );
    }

    #[test]
    fn proxy_config_serde_defaults_roundtrip() {
        let cfg: ProxyConfig = serde_json::from_value(json!({
            "path": "/helpers/lamp",
            "target": "/devices/lamp",
            "traits": ["switch@1"]
        }))
        .expect("deserializes with defaults");
        assert_eq!(cfg.name, None);
        assert_eq!(cfg.fallback, None);
        assert_eq!(cfg.transform, ProxyTransform::None);
        assert!(!cfg.read_only);
        assert!(cfg.parse().is_ok());
    }

    #[test]
    fn dependency_graph_rejects_live_repoint_cycles_and_rolls_back() {
        let cfg = HelpersConfig::new("/helpers")
            .with_proxy(ProxyConfig::new("/helpers/a", "/helpers/b", ["switch@1"]))
            .with_proxy(ProxyConfig::new("/helpers/b", "/devices/real", ["switch@1"]));
        let mut graph = DependencyGraph::from_config(&cfg);
        assert!(matches!(
            graph.try_repoint("/helpers/b", "/helpers/a", None),
            Err(HelpersError::GroupCycle(_))
        ));
        // Graph stays intact after refused repoint: repointing to another real device succeeds.
        assert!(graph
            .try_repoint("/helpers/b", "/devices/other", None)
            .is_ok());
    }

    #[test]
    fn effective_availability_recovers_to_up_after_repoint_without_fallback() {
        let mut state = ProxyState::new(Path::new("/devices/a").unwrap(), None);
        assert_eq!(state.effective_availability(), None);

        state.primary.availability = SourceAvailability::Down;
        assert_eq!(state.effective_availability(), Some("down"));
        state.last_emitted_availability = Some("down");

        // Repointing replaces primary with a fresh Unknown slot; availability must recover to "up".
        state.primary = SourceSlot::new(Path::new("/devices/b").unwrap());
        assert_eq!(state.effective_availability(), Some("up"));
    }
}