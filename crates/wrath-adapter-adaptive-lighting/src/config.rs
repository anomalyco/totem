//! Validated configuration for the Circadian Adaptive Lighting adapter.
//!
//! Everything here is a value: the same configuration always validates to the same result,
//! and nothing reads a clock, a socket or the environment. The shell only ever sees a
//! [`AdaptiveLightingConfig`] that has already passed [`AdaptiveLightingConfig::validate`],
//! so the pure reducer can treat every limit as an invariant.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Smallest Kelvin value any curve may use.
pub const MIN_SUPPORTED_KELVIN: u32 = 1_000;

/// Largest Kelvin value any curve may use.
pub const MAX_SUPPORTED_KELVIN: u32 = 20_000;

/// Largest absolute sunrise or sunset offset, in minutes.
pub const MAX_TRANSITION_OFFSET_MINUTES: i32 = 180;

/// Largest number of zones one adapter instance may own.
pub const MAX_ZONES: usize = 64;

/// Largest number of lights one zone may contain.
pub const MAX_LIGHTS_PER_ZONE: usize = 128;

/// Largest number of lights one adapter instance may manage.
pub const MAX_LIGHTS: usize = 512;

/// Default warm end of the circadian curve.
pub const DEFAULT_MIN_KELVIN: u32 = 2_200;

/// Default cool end of the circadian curve.
pub const DEFAULT_MAX_KELVIN: u32 = 5_500;

/// Default lowest bright end of the circadian curve.
pub const DEFAULT_MIN_BRIGHTNESS: f64 = 0.20;

/// Default highest bright end of the circadian curve.
pub const DEFAULT_MAX_BRIGHTNESS: f64 = 1.00;

/// Default level used while sleep mode is on.
pub const DEFAULT_SLEEP_BRIGHTNESS: f64 = 0.10;

/// Default colour temperature used while sleep mode is on.
pub const DEFAULT_SLEEP_KELVIN: u32 = 2_000;

/// Default adapter name, also the last segment of the derived principal.
pub const DEFAULT_ADAPTER_NAME: &str = "adaptive_lighting";

/// Default prefix the adapter owns on the bus.
pub const DEFAULT_OWNED_PREFIX: &str = "/adaptive_lighting";

/// Default route glob the adapter observes for `clock.tick@1` events.
pub const DEFAULT_CLOCK_GLOB: &str = "/adapters/clock/**";

/// Default route glob the adapter observes for `sun@1` events.
pub const DEFAULT_SUN_GLOB: &str = "/**";

/// Default route glob the adapter observes for light state facts.
pub const DEFAULT_LIGHT_GLOB: &str = "/**";

/// A deterministic validation failure.
///
/// The message is built only from the configuration it rejects, so it never carries a secret,
/// a local path or a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// Field that failed validation.
    pub field: String,
    /// Human-readable reason.
    pub message: String,
}

impl ConfigError {
    /// Creates a validation failure for `field`.
    pub fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for ConfigError {}

/// The smooth circadian curve applied between night and day.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CircadianCurve {
    /// Warmest colour temperature, used at night.
    pub min_kelvin: u32,
    /// Coolest colour temperature, used in full daylight.
    pub max_kelvin: u32,
    /// Lowest brightness, used at night.
    pub min_brightness: f64,
    /// Highest brightness, used in full daylight.
    pub max_brightness: f64,
    /// Minutes by which the morning ramp is delayed (positive) or advanced (negative).
    pub sunrise_offset_minutes: i32,
    /// Minutes by which the evening ramp is delayed (positive) or advanced (negative).
    pub sunset_offset_minutes: i32,
}

impl Default for CircadianCurve {
    fn default() -> Self {
        Self {
            min_kelvin: DEFAULT_MIN_KELVIN,
            max_kelvin: DEFAULT_MAX_KELVIN,
            min_brightness: DEFAULT_MIN_BRIGHTNESS,
            max_brightness: DEFAULT_MAX_BRIGHTNESS,
            sunrise_offset_minutes: 0,
            sunset_offset_minutes: 0,
        }
    }
}

impl CircadianCurve {
    /// Validates every bound of the curve.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when a Kelvin value is outside the supported range, the warm end is not
    /// strictly below the cool end, a brightness is not finite or is outside `0.0..=1.0`, the
    /// low end is not strictly below the high end, or an offset exceeds
    /// [`MAX_TRANSITION_OFFSET_MINUTES`].
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(MIN_SUPPORTED_KELVIN..=MAX_SUPPORTED_KELVIN).contains(&self.min_kelvin) {
            return Err(ConfigError::new(
                "curve.min_kelvin",
                format!("must be between {MIN_SUPPORTED_KELVIN} and {MAX_SUPPORTED_KELVIN}"),
            ));
        }
        if !(MIN_SUPPORTED_KELVIN..=MAX_SUPPORTED_KELVIN).contains(&self.max_kelvin) {
            return Err(ConfigError::new(
                "curve.max_kelvin",
                format!("must be between {MIN_SUPPORTED_KELVIN} and {MAX_SUPPORTED_KELVIN}"),
            ));
        }
        if self.min_kelvin >= self.max_kelvin {
            return Err(ConfigError::new(
                "curve.min_kelvin",
                "must be strictly below curve.max_kelvin",
            ));
        }

        if !self.min_brightness.is_finite() || !(0.0..=1.0).contains(&self.min_brightness) {
            return Err(ConfigError::new(
                "curve.min_brightness",
                "must be a finite number in 0.0..=1.0",
            ));
        }
        if !self.max_brightness.is_finite() || !(0.0..=1.0).contains(&self.max_brightness) {
            return Err(ConfigError::new(
                "curve.max_brightness",
                "must be a finite number in 0.0..=1.0",
            ));
        }
        if self.min_brightness >= self.max_brightness {
            return Err(ConfigError::new(
                "curve.min_brightness",
                "must be strictly below curve.max_brightness",
            ));
        }

        for (field, offset) in [
            ("curve.sunrise_offset_minutes", self.sunrise_offset_minutes),
            ("curve.sunset_offset_minutes", self.sunset_offset_minutes),
        ] {
            if offset.unsigned_abs() > MAX_TRANSITION_OFFSET_MINUTES as u32 {
                return Err(ConfigError::new(
                    field,
                    format!("must be within +/-{MAX_TRANSITION_OFFSET_MINUTES} minutes"),
                ));
            }
        }

        Ok(())
    }
}

/// Sleep-mode target and its startup default.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SleepConfig {
    /// Brightness commanded while sleep mode is on.
    pub brightness: f64,
    /// Colour temperature commanded while sleep mode is on.
    pub kelvin: u32,
    /// Whether sleep mode starts enabled.
    pub default_on: bool,
}

impl Default for SleepConfig {
    fn default() -> Self {
        Self {
            brightness: DEFAULT_SLEEP_BRIGHTNESS,
            kelvin: DEFAULT_SLEEP_KELVIN,
            default_on: false,
        }
    }
}

impl SleepConfig {
    /// Validates the sleep target.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when the brightness is not finite or outside `0.0..=1.0`, or the Kelvin
    /// value is outside the supported range.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.brightness.is_finite() || !(0.0..=1.0).contains(&self.brightness) {
            return Err(ConfigError::new(
                "sleep.brightness",
                "must be a finite number in 0.0..=1.0",
            ));
        }
        if !(MIN_SUPPORTED_KELVIN..=MAX_SUPPORTED_KELVIN).contains(&self.kelvin) {
            return Err(ConfigError::new(
                "sleep.kelvin",
                format!("must be between {MIN_SUPPORTED_KELVIN} and {MAX_SUPPORTED_KELVIN}"),
            ));
        }
        Ok(())
    }
}

/// Tolerance used to tell a human adjustment from a commanded value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OverrideTolerance {
    /// Brightness difference that counts as a real change after a command was acknowledged.
    pub brightness: f64,
    /// Kelvin difference that counts as a real change after a command was acknowledged.
    pub kelvin: u32,
    /// Wider brightness difference accepted as the first acknowledgement of a command.
    pub ack_brightness: f64,
    /// Wider Kelvin difference accepted as the first acknowledgement of a command.
    pub ack_kelvin: u32,
}

impl Default for OverrideTolerance {
    fn default() -> Self {
        Self {
            brightness: 0.03,
            kelvin: 50,
            ack_brightness: 0.08,
            ack_kelvin: 350,
        }
    }
}

impl OverrideTolerance {
    /// Validates the tolerances.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when a tolerance is not finite, is negative, or the acknowledgement
    /// tolerance is smaller than the change tolerance it is supposed to cover.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.brightness.is_finite() || !(0.0..=0.5).contains(&self.brightness) {
            return Err(ConfigError::new(
                "tolerance.brightness",
                "must be a finite number in 0.0..=0.5",
            ));
        }
        if !self.ack_brightness.is_finite() || !(0.0..=0.5).contains(&self.ack_brightness) {
            return Err(ConfigError::new(
                "tolerance.ack_brightness",
                "must be a finite number in 0.0..=0.5",
            ));
        }
        if self.ack_brightness < self.brightness {
            return Err(ConfigError::new(
                "tolerance.ack_brightness",
                "must be at least tolerance.brightness",
            ));
        }
        if self.kelvin > 2_000 {
            return Err(ConfigError::new(
                "tolerance.kelvin",
                "must be at most 2000 Kelvin",
            ));
        }
        if self.ack_kelvin > 3_000 {
            return Err(ConfigError::new(
                "tolerance.ack_kelvin",
                "must be at most 3000 Kelvin",
            ));
        }
        if self.ack_kelvin < self.kelvin {
            return Err(ConfigError::new(
                "tolerance.ack_kelvin",
                "must be at least tolerance.kelvin",
            ));
        }
        Ok(())
    }
}

/// Whether a light is known to support a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Learn from observed facts; command only once the light has reported the capability.
    #[default]
    Auto,
    /// The light supports the capability; command it even before the first observation.
    Yes,
    /// The light does not support the capability; never command it.
    No,
}

impl Capability {
    /// Returns `true` when the light should be commanded.
    ///
    /// `observed` is `Some(true)` once the light has reported the capability.
    pub fn should_command(self, observed: Option<bool>) -> bool {
        match self {
            Self::Yes => true,
            Self::No => false,
            Self::Auto => observed == Some(true),
        }
    }
}

/// One light a zone adapts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LightConfig {
    /// Absolute path of the light thing.
    pub path: String,
    /// Whether the light accepts `brightness@1` Requests.
    pub brightness: Capability,
    /// Whether the light accepts `color_temp@1` Requests.
    pub color_temp: Capability,
}

impl Default for LightConfig {
    fn default() -> Self {
        Self {
            path: String::new(),
            brightness: Capability::Auto,
            color_temp: Capability::Auto,
        }
    }
}

impl LightConfig {
    /// Creates a light configuration with both capabilities set to [`Capability::Auto`].
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            ..Self::default()
        }
    }

    /// Overrides the brightness capability.
    pub fn with_brightness(mut self, capability: Capability) -> Self {
        self.brightness = capability;
        self
    }

    /// Overrides the colour-temperature capability.
    pub fn with_color_temp(mut self, capability: Capability) -> Self {
        self.color_temp = capability;
        self
    }
}

/// One independently switchable zone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ZoneConfig {
    /// Zone name, also the path segment under the adapter's owned prefix.
    pub name: String,
    /// Whether adaptation is active for this zone.
    pub enabled: bool,
    /// Room names or stable room ids. Listed lights take precedence over room membership.
    #[serde(default)]
    pub rooms: Vec<String>,
    /// Lights the zone adapts.
    pub lights: Vec<LightConfig>,
}

impl Default for ZoneConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: true,
            rooms: Vec::new(),
            lights: Vec::new(),
        }
    }
}

impl ZoneConfig {
    /// Creates an enabled zone with `lights`.
    pub fn new(name: impl Into<String>, lights: Vec<LightConfig>) -> Self {
        Self {
            name: name.into(),
            lights,
            ..Self::default()
        }
    }

    /// Marks the zone disabled.
    pub fn disabled(mut self) -> Self {
        self.enabled = false;
        self
    }

    /// Validates the zone name and its lights.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when the name is not one path segment, the zone has no room or light, or a
    /// light path is not an absolute path.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_segment("zone.name", &self.name)?;
        if self.rooms.len() > MAX_LIGHTS_PER_ZONE
            || self
                .rooms
                .iter()
                .any(|room| wrath_adapter_sdk::layout::check_name(room).is_err())
        {
            return Err(ConfigError::new(
                "zone.rooms",
                "Use a list of valid room names or ids.",
            ));
        }
        if self.lights.is_empty() && self.rooms.is_empty() {
            return Err(ConfigError::new(
                "zone.lights",
                format!(
                    "zone '{}' must contain at least one light or room",
                    self.name
                ),
            ));
        }
        if self.lights.len() > MAX_LIGHTS_PER_ZONE {
            return Err(ConfigError::new(
                "zone.lights",
                format!("at most {MAX_LIGHTS_PER_ZONE} lights are allowed per zone"),
            ));
        }
        for light in &self.lights {
            validate_absolute_path("light.path", &light.path)?;
        }
        Ok(())
    }
}

/// Complete configuration for one Circadian Adaptive Lighting adapter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdaptiveLightingConfig {
    /// Adapter name, also the last segment of the derived principal.
    pub adapter_name: String,
    #[cfg(feature = "host")]
    /// Private runtime checkpoint in the hub's data directory, when configured.
    #[serde(skip)]
    pub state_file: Option<std::path::PathBuf>,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// Zones to adapt.
    pub zones: Vec<ZoneConfig>,
    /// Smooth night-to-day curve.
    pub curve: CircadianCurve,
    /// Sleep-mode target.
    pub sleep: SleepConfig,
    /// Manual-override tolerances.
    pub tolerance: OverrideTolerance,
    /// Brightness difference ignored when deciding whether to send a Request.
    pub brightness_deadband: f64,
    /// Kelvin difference ignored when deciding whether to send a Request.
    pub kelvin_deadband: u32,
    /// Deadline for each light Request, in milliseconds.
    pub command_deadline_ms: u64,
    /// Route glob observed for `clock.tick@1`.
    pub clock_glob: String,
    /// Route glob observed for `sun@1`.
    pub sun_glob: String,
    /// Route glob observed for light state facts.
    pub light_glob: String,
}

impl Default for AdaptiveLightingConfig {
    fn default() -> Self {
        Self {
            adapter_name: DEFAULT_ADAPTER_NAME.to_string(),
            #[cfg(feature = "host")]
            state_file: None,
            owned_prefix: DEFAULT_OWNED_PREFIX.to_string(),
            zones: Vec::new(),
            curve: CircadianCurve::default(),
            sleep: SleepConfig::default(),
            tolerance: OverrideTolerance::default(),
            brightness_deadband: 0.01,
            kelvin_deadband: 20,
            command_deadline_ms: 1_500,
            clock_glob: DEFAULT_CLOCK_GLOB.to_string(),
            sun_glob: DEFAULT_SUN_GLOB.to_string(),
            light_glob: DEFAULT_LIGHT_GLOB.to_string(),
        }
    }
}

impl AdaptiveLightingConfig {
    /// Creates a configuration that owns `owned_prefix` and has no zones yet.
    pub fn new(owned_prefix: impl Into<String>) -> Self {
        Self {
            owned_prefix: owned_prefix.into(),
            ..Self::default()
        }
    }

    /// Adds a zone.
    pub fn with_zone(mut self, zone: ZoneConfig) -> Self {
        self.zones.push(zone);
        self
    }

    /// Replaces the circadian curve.
    pub fn with_curve(mut self, curve: CircadianCurve) -> Self {
        self.curve = curve;
        self
    }

    /// Replaces the sleep-mode configuration.
    pub fn with_sleep(mut self, sleep: SleepConfig) -> Self {
        self.sleep = sleep;
        self
    }

    /// Replaces the manual-override tolerances.
    pub fn with_tolerance(mut self, tolerance: OverrideTolerance) -> Self {
        self.tolerance = tolerance;
        self
    }

    /// Returns the absolute path of `zone`'s status thing.
    pub fn zone_path(&self, zone: &str) -> String {
        format!(
            "{}/{}",
            self.owned_prefix.trim_end_matches('/'),
            zone.trim_matches('/')
        )
    }

    /// Validates the complete configuration.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for an invalid adapter name, prefix, route glob, limit, duplicate zone
    /// name, duplicate light path, or a light path outside the adapter's own owned prefix.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_segment("adapter_name", &self.adapter_name)?;
        validate_absolute_path("owned_prefix", &self.owned_prefix)?;
        if self.owned_prefix.trim_end_matches('/').is_empty() {
            return Err(ConfigError::new("owned_prefix", "must not be the root '/'"));
        }
        let prefix = self.owned_prefix.trim_end_matches('/');
        for reserved in ["/system", "/adapters", "/principals", "/agents"] {
            if is_under(prefix, reserved) {
                return Err(ConfigError::new(
                    "owned_prefix",
                    format!("must not be under reserved prefix '{reserved}'"),
                ));
            }
        }

        validate_route_glob("clock_glob", &self.clock_glob)?;
        validate_route_glob("sun_glob", &self.sun_glob)?;
        validate_route_glob("light_glob", &self.light_glob)?;

        self.curve.validate()?;
        self.sleep.validate()?;
        self.tolerance.validate()?;

        if !self.brightness_deadband.is_finite() || !(0.0..=0.5).contains(&self.brightness_deadband)
        {
            return Err(ConfigError::new(
                "brightness_deadband",
                "must be a finite number in 0.0..=0.5",
            ));
        }
        if self.kelvin_deadband > 1_000 {
            return Err(ConfigError::new(
                "kelvin_deadband",
                "must be at most 1000 Kelvin",
            ));
        }
        if !(1..=60_000).contains(&self.command_deadline_ms) {
            return Err(ConfigError::new(
                "command_deadline_ms",
                "must be between 1 and 60000",
            ));
        }

        if self.zones.is_empty() {
            return Err(ConfigError::new(
                "zones",
                "at least one zone must be configured",
            ));
        }
        if self.zones.len() > MAX_ZONES {
            return Err(ConfigError::new(
                "zones",
                format!("at most {MAX_ZONES} zones are allowed"),
            ));
        }

        let mut zone_names = BTreeSet::new();
        let mut light_paths = BTreeMap::new();
        for zone in &self.zones {
            zone.validate()?;
            if !zone_names.insert(zone.name.clone()) {
                return Err(ConfigError::new(
                    "zone.name",
                    format!("duplicate zone name '{}'", zone.name),
                ));
            }
            for light in &zone.lights {
                if is_under(&light.path, prefix) {
                    return Err(ConfigError::new(
                        "light.path",
                        format!(
                            "light '{}' must not be inside the adapter's owned prefix '{}'",
                            light.path, self.owned_prefix
                        ),
                    ));
                }
                if let Some(previous) = light_paths.insert(light.path.clone(), zone.name.clone()) {
                    return Err(ConfigError::new(
                        "light.path",
                        format!(
                            "light '{}' appears in both zone '{}' and zone '{}'",
                            light.path, previous, zone.name
                        ),
                    ));
                }
            }
        }
        if light_paths.len() > MAX_LIGHTS {
            return Err(ConfigError::new(
                "zones",
                format!("at most {MAX_LIGHTS} lights are allowed in total"),
            ));
        }

        Ok(())
    }
}

/// Validates one non-empty path segment (adapter or zone name).
fn validate_segment(field: &str, value: &str) -> Result<(), ConfigError> {
    if value.is_empty() {
        return Err(ConfigError::new(field, "must not be empty"));
    }
    if value == "." || value == ".." || value.contains('/') {
        return Err(ConfigError::new(
            field,
            "must be a single path segment without '/'",
        ));
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(ConfigError::new(
            field,
            "may only contain ASCII alphanumerics, '.', '_' and '-'",
        ));
    }
    Ok(())
}

/// Validates an absolute bus path without empty, `.` or `..` segments.
fn validate_absolute_path(field: &str, value: &str) -> Result<(), ConfigError> {
    if !value.starts_with('/') {
        return Err(ConfigError::new(field, "must start with '/'"));
    }
    let body = value.trim_start_matches('/');
    if body.is_empty() {
        if field == "owned_prefix" {
            return Err(ConfigError::new(field, "must not be the root '/'"));
        }
        return Err(ConfigError::new(field, "must not be empty"));
    }
    if value.ends_with('/') {
        return Err(ConfigError::new(field, "must not end with '/'"));
    }
    for segment in body.split('/') {
        if segment.is_empty() {
            return Err(ConfigError::new(field, "must not contain empty segments"));
        }
        if segment == "." || segment == ".." {
            return Err(ConfigError::new(
                field,
                "must not contain '.' or '..' segments",
            ));
        }
        if !segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(ConfigError::new(
                field,
                "segments may only contain ASCII alphanumerics, '.', '_' and '-'",
            ));
        }
    }
    Ok(())
}

/// Validates a route glob: an absolute path where the final segment may be `**` and any
/// segment may be `*`.
fn validate_route_glob(field: &str, value: &str) -> Result<(), ConfigError> {
    if !value.starts_with('/') {
        return Err(ConfigError::new(field, "must start with '/'"));
    }
    if value.ends_with('/') && value != "/" {
        return Err(ConfigError::new(field, "must not end with '/'"));
    }
    for segment in value.trim_start_matches('/').split('/') {
        if segment.is_empty() {
            return Err(ConfigError::new(field, "must not contain empty segments"));
        }
        if segment == "*" || segment == "**" {
            continue;
        }
        if segment.contains('*') {
            return Err(ConfigError::new(field, "a '*' must occupy a whole segment"));
        }
        if segment == "." || segment == ".." {
            return Err(ConfigError::new(
                field,
                "must not contain '.' or '..' segments",
            ));
        }
        if !segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(ConfigError::new(
                field,
                "segments may only contain ASCII alphanumerics, '.', '_' and '-'",
            ));
        }
    }
    Ok(())
}

/// Returns `true` when `path` is `prefix` or below it.
fn is_under(path: &str, prefix: &str) -> bool {
    let path = path.trim_end_matches('/');
    let prefix = prefix.trim_end_matches('/');
    path == prefix || path.starts_with(&format!("{prefix}/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn light(path: &str) -> LightConfig {
        LightConfig::new(path)
    }

    fn minimal() -> AdaptiveLightingConfig {
        AdaptiveLightingConfig::new("/adaptive")
            .with_zone(ZoneConfig::new("living", vec![light("/lights/lamp")]))
    }

    #[test]
    fn a_minimal_configuration_validates() {
        minimal().validate().expect("minimal config validates");
    }

    #[test]
    fn duplicate_zone_names_are_rejected() {
        let config = AdaptiveLightingConfig::new("/adaptive")
            .with_zone(ZoneConfig::new("living", vec![light("/lights/a")]))
            .with_zone(ZoneConfig::new("living", vec![light("/lights/b")]));
        let err = config.validate().expect_err("duplicate zone name");
        assert!(err.to_string().contains("duplicate zone name"), "{err}");
    }

    #[test]
    fn duplicate_light_paths_are_rejected() {
        let config = AdaptiveLightingConfig::new("/adaptive")
            .with_zone(ZoneConfig::new("living", vec![light("/lights/a")]))
            .with_zone(ZoneConfig::new("office", vec![light("/lights/a")]));
        let err = config.validate().expect_err("duplicate light path");
        assert!(err.to_string().contains("appears in both"), "{err}");
    }

    #[test]
    fn a_light_inside_the_owned_prefix_is_rejected() {
        let config = AdaptiveLightingConfig::new("/adaptive")
            .with_zone(ZoneConfig::new("living", vec![light("/adaptive/lamp")]));
        let err = config.validate().expect_err("light inside owned prefix");
        assert!(err.to_string().contains("must not be inside"), "{err}");
    }

    #[test]
    fn curve_bounds_are_enforced() {
        let config = minimal().with_curve(CircadianCurve {
            min_kelvin: 6_000,
            max_kelvin: 5_000,
            ..CircadianCurve::default()
        });
        assert!(config.validate().is_err());

        let config = minimal().with_curve(CircadianCurve {
            min_brightness: 0.8,
            max_brightness: 0.2,
            ..CircadianCurve::default()
        });
        assert!(config.validate().is_err());

        let config = minimal().with_curve(CircadianCurve {
            sunrise_offset_minutes: 181,
            ..CircadianCurve::default()
        });
        assert!(config.validate().is_err());
    }

    #[test]
    fn sleep_bounds_are_enforced() {
        let config = minimal().with_sleep(SleepConfig {
            brightness: 1.5,
            ..SleepConfig::default()
        });
        assert!(config.validate().is_err());

        let config = minimal().with_sleep(SleepConfig {
            kelvin: 100,
            ..SleepConfig::default()
        });
        assert!(config.validate().is_err());
    }

    #[test]
    fn tolerance_ordering_is_enforced() {
        let config = minimal().with_tolerance(OverrideTolerance {
            brightness: 0.1,
            ack_brightness: 0.05,
            ..OverrideTolerance::default()
        });
        assert!(config.validate().is_err());
    }

    #[test]
    fn reserved_and_root_prefixes_are_rejected() {
        assert!(AdaptiveLightingConfig::new("/")
            .with_zone(ZoneConfig::new("living", vec![light("/lights/a")]))
            .validate()
            .is_err());
        assert!(AdaptiveLightingConfig::new("/adapters/lighting")
            .with_zone(ZoneConfig::new("living", vec![light("/lights/a")]))
            .validate()
            .is_err());
    }

    #[test]
    fn capability_should_command_matches_auto_semantics() {
        assert!(Capability::Yes.should_command(None));
        assert!(!Capability::No.should_command(Some(true)));
        assert!(!Capability::Auto.should_command(None));
        assert!(Capability::Auto.should_command(Some(true)));
        assert!(!Capability::Auto.should_command(Some(false)));
    }

    #[test]
    fn zone_path_is_derived_from_the_prefix() {
        let config = AdaptiveLightingConfig::new("/adaptive/");
        assert_eq!(config.zone_path("living"), "/adaptive/living");
    }
}
