//! Declarative configuration for the virtual power and energy estimator.
//!
//! Configuration is plain data: an owned prefix, an integration policy and a bounded table of
//! device estimates. Validation is a pure function that runs before anything is mounted, so an
//! invalid path, a duplicate key or a dependency cycle fails at startup rather than half-way
//! through the first observation.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::{PowerCalcError, PowerCalcResult};
use crate::model::{GroupSource, PowerModel, MAX_GROUP_SOURCES};

/// Adapter name used when the caller does not override it.
pub const DEFAULT_ADAPTER_NAME: &str = "powercalc";

/// Prefix owned by the adapter when the caller does not override it.
pub const DEFAULT_OWNED_PREFIX: &str = "/adapters/powercalc";

/// Maximum number of virtual devices one adapter instance may estimate.
pub const MAX_DEVICES: usize = 128;

/// Maximum number of distinct watched bus paths (sources plus real power sensors).
pub const MAX_WATCHED_PATHS: usize = 256;

/// Maximum length of a configured path.
pub const MAX_PATH_LEN: usize = 256;

/// Maximum length of a device display name.
pub const MAX_NAME_LEN: usize = 128;

/// Maximum length of the adapter name.
pub const MAX_ADAPTER_NAME_LEN: usize = 64;

/// Default longest interval, in seconds, that is integrated across a sample gap.
pub const DEFAULT_MAX_GAP_SECS: i64 = 3_600;

/// Hard ceiling for the integration gap (7 days).
pub const MAX_GAP_SECS_CEILING: i64 = 7 * 86_400;

/// Default ceiling on the magnitude of one estimated wattage (100 kW).
pub const DEFAULT_MAX_ABS_WATTS: f64 = 100_000.0;

/// Hard ceiling on a configured wattage bound (1 GW).
pub const MAX_ABS_WATTS_CEILING: f64 = 1_000_000_000.0;

/// Default ceiling on a cumulative energy counter (1 TWh).
pub const DEFAULT_MAX_CUMULATIVE_KWH: f64 = 1_000_000_000.0;

/// How elapsed time between two samples is turned into energy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationMethod {
    /// Average the previous and current wattage (trapezoidal rule).
    #[default]
    Trapezoidal,
    /// Hold the previous wattage for the whole interval (left Riemann sum).
    LeftRiemann,
}

/// One virtual meter: a watched Thing, a power model and the Thing this adapter owns.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    /// Stable key, also the final segment of the owned Thing path.
    pub key: String,
    /// Optional display name carried in logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Absolute path of the Thing whose Facts describe this device.
    pub source_path: String,
    /// Model that turns the observed state into watts.
    pub model: PowerModel,
}

impl DeviceConfig {
    /// Creates a device estimate for `source_path` using `model`.
    pub fn new(key: impl Into<String>, source_path: impl Into<String>, model: PowerModel) -> Self {
        Self {
            key: key.into(),
            name: None,
            source_path: source_path.into(),
            model,
        }
    }

    /// Sets a human-readable display name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Validates the key, name, source path and model in isolation.
    pub fn validate(&self) -> PowerCalcResult<()> {
        validate_key(&self.key)?;
        if let Some(name) = &self.name {
            validate_name(name)?;
        }
        validate_path(&self.source_path)?;
        self.model.validate()
    }
}

/// Everything one virtual power and energy estimator instance will mount and watch.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PowerCalcConfig {
    /// Adapter name; becomes the `/adapters/<name>` principal.
    pub adapter_name: String,
    /// Subtree every virtual meter Thing lives under.
    pub owned_prefix: String,
    /// Longest interval, in seconds, integrated across a sample gap.
    pub max_gap_secs: i64,
    /// Ceiling on the magnitude of one estimated wattage.
    pub max_abs_watts: f64,
    /// Ceiling on a cumulative energy counter.
    pub max_cumulative_kwh: f64,
    /// Integration rule used between samples.
    pub integration: IntegrationMethod,
    /// Virtual devices.
    pub devices: Vec<DeviceConfig>,
}

impl Default for PowerCalcConfig {
    fn default() -> Self {
        Self {
            adapter_name: DEFAULT_ADAPTER_NAME.to_owned(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_owned(),
            max_gap_secs: DEFAULT_MAX_GAP_SECS,
            max_abs_watts: DEFAULT_MAX_ABS_WATTS,
            max_cumulative_kwh: DEFAULT_MAX_CUMULATIVE_KWH,
            integration: IntegrationMethod::Trapezoidal,
            devices: Vec::new(),
        }
    }
}

impl PowerCalcConfig {
    /// Creates an empty configuration owning `owned_prefix`.
    pub fn new(owned_prefix: impl Into<String>) -> Self {
        Self {
            owned_prefix: owned_prefix.into(),
            ..Self::default()
        }
    }

    /// Overrides the adapter name.
    pub fn with_adapter_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Overrides the integration policy.
    pub fn with_integration(mut self, integration: IntegrationMethod) -> Self {
        self.integration = integration;
        self
    }

    /// Overrides the stale-gap budget, in seconds.
    pub fn with_max_gap_secs(mut self, max_gap_secs: i64) -> Self {
        self.max_gap_secs = max_gap_secs;
        self
    }

    /// Adds one virtual device.
    pub fn with_device(mut self, device: DeviceConfig) -> Self {
        self.devices.push(device);
        self
    }

    /// Returns the owned Thing path for `key`.
    pub fn device_path(&self, key: &str) -> String {
        format!("{}/{key}", self.owned_prefix)
    }

    /// Returns every distinct path whose Facts the adapter must observe.
    pub fn watched_paths(&self) -> Vec<String> {
        let mut paths: BTreeSet<String> = self
            .devices
            .iter()
            .map(|device| device.source_path.clone())
            .collect();
        for device in &self.devices {
            if let PowerModel::GroupSum { sources } = &device.model {
                for source in sources {
                    if let GroupSource::Power { path } = source {
                        paths.insert(path.clone());
                    }
                }
            }
        }
        paths.into_iter().collect()
    }

    /// Returns the distinct real power sensor paths used by group sums.
    pub fn external_power_paths(&self) -> Vec<String> {
        let mut paths: BTreeSet<String> = BTreeSet::new();
        for device in &self.devices {
            if let PowerModel::GroupSum { sources } = &device.model {
                for source in sources {
                    if let GroupSource::Power { path } = source {
                        paths.insert(path.clone());
                    }
                }
            }
        }
        paths.into_iter().collect()
    }

    /// Validates the whole configuration, including the dependency graph.
    pub fn validate(&self) -> PowerCalcResult<()> {
        validate_adapter_name(&self.adapter_name)?;
        validate_path(&self.owned_prefix)?;
        if self.owned_prefix == "/adapters" || is_under(&self.owned_prefix, "/system") {
            return Err(PowerCalcError::InvalidConfig(format!(
                "owned_prefix '{}' claims a reserved subtree",
                self.owned_prefix
            )));
        }
        if !(0..=MAX_GAP_SECS_CEILING).contains(&self.max_gap_secs) {
            return Err(PowerCalcError::OutOfRange {
                field: "max_gap_secs",
                value: self.max_gap_secs as f64,
                min: 0.0,
                max: MAX_GAP_SECS_CEILING as f64,
            });
        }
        if !self.max_abs_watts.is_finite()
            || !(1.0..=MAX_ABS_WATTS_CEILING).contains(&self.max_abs_watts)
        {
            return Err(PowerCalcError::OutOfRange {
                field: "max_abs_watts",
                value: self.max_abs_watts,
                min: 1.0,
                max: MAX_ABS_WATTS_CEILING,
            });
        }
        if !self.max_cumulative_kwh.is_finite() || self.max_cumulative_kwh <= 0.0 {
            return Err(PowerCalcError::NotFinite {
                field: "max_cumulative_kwh",
            });
        }
        if self.devices.len() > MAX_DEVICES {
            return Err(PowerCalcError::TooMany {
                what: "devices",
                actual: self.devices.len(),
                max: MAX_DEVICES,
            });
        }

        let keys: BTreeSet<&str> = self.devices.iter().map(|d| d.key.as_str()).collect();
        if keys.len() != self.devices.len() {
            let mut seen: BTreeSet<&str> = BTreeSet::new();
            for device in &self.devices {
                if !seen.insert(device.key.as_str()) {
                    return Err(PowerCalcError::DuplicateDevice(device.key.clone()));
                }
            }
        }
        for device in &self.devices {
            device.validate()?;
            if is_under(&device.source_path, &self.owned_prefix)
                || device.source_path == self.owned_prefix
            {
                return Err(PowerCalcError::InvalidConfig(format!(
                    "device '{}' must not watch its own owned subtree '{}'",
                    device.key, self.owned_prefix
                )));
            }
            if let PowerModel::GroupSum { sources } = &device.model {
                if sources.len() > MAX_GROUP_SOURCES {
                    return Err(PowerCalcError::TooMany {
                        what: "group_sum sources",
                        actual: sources.len(),
                        max: MAX_GROUP_SOURCES,
                    });
                }
                for source in sources {
                    match source {
                        GroupSource::Device { key } => {
                            if !keys.contains(key.as_str()) {
                                return Err(PowerCalcError::UnknownDevice(key.clone()));
                            }
                        }
                        GroupSource::Power { path } => {
                            validate_path(path)?;
                            if is_under(path, &self.owned_prefix) || path == &self.owned_prefix {
                                return Err(PowerCalcError::InvalidConfig(format!(
                                    "group source '{path}' must not be inside the owned subtree"
                                )));
                            }
                        }
                    }
                }
            }
        }

        let watched = self.watched_paths();
        if watched.len() > MAX_WATCHED_PATHS {
            return Err(PowerCalcError::TooMany {
                what: "watched paths",
                actual: watched.len(),
                max: MAX_WATCHED_PATHS,
            });
        }
        topological_order(&self.devices)?;
        Ok(())
    }
}

/// Returns `true` when `path` lies at or below `prefix`.
fn is_under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Validates an absolute Totem path without depending on `totem-core`.
pub fn validate_path(raw: &str) -> PowerCalcResult<()> {
    if raw.len() > MAX_PATH_LEN {
        return Err(PowerCalcError::TooMany {
            what: "path length",
            actual: raw.len(),
            max: MAX_PATH_LEN,
        });
    }
    let invalid = |reason: &str| PowerCalcError::InvalidPath {
        path: raw.to_owned(),
        reason: reason.to_owned(),
    };
    if !raw.starts_with('/') {
        return Err(invalid("must start with '/'"));
    }
    if raw == "/" {
        return Err(invalid("must not be the root path"));
    }
    if raw.ends_with('/') {
        return Err(invalid("must not end with '/'"));
    }
    for segment in raw[1..].split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(invalid("contains an empty or relative segment"));
        }
        if !segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            return Err(invalid("contains an unsupported character"));
        }
    }
    Ok(())
}

/// Validates a device key: exactly one path segment.
pub fn validate_key(key: &str) -> PowerCalcResult<()> {
    if key.is_empty()
        || key == "."
        || key == ".."
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(PowerCalcError::InvalidKey(key.to_owned()));
    }
    Ok(())
}

/// Validates a display name.
pub fn validate_name(name: &str) -> PowerCalcResult<()> {
    if name.trim().is_empty() || name.trim() != name {
        return Err(PowerCalcError::InvalidName(
            "name must not be empty or padded with whitespace".to_owned(),
        ));
    }
    if name.len() > MAX_NAME_LEN {
        return Err(PowerCalcError::TooMany {
            what: "name length",
            actual: name.len(),
            max: MAX_NAME_LEN,
        });
    }
    if name.chars().any(char::is_control) {
        return Err(PowerCalcError::InvalidName(
            "name must not contain control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validates the adapter name, which becomes a principal segment.
pub fn validate_adapter_name(name: &str) -> PowerCalcResult<()> {
    if name.is_empty() || name.len() > MAX_ADAPTER_NAME_LEN {
        return Err(PowerCalcError::InvalidName(format!(
            "adapter name must be 1..={MAX_ADAPTER_NAME_LEN} bytes"
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(PowerCalcError::InvalidName(
            "adapter name must be ASCII alphanumeric, '-' or '_'".to_owned(),
        ));
    }
    Ok(())
}

/// Returns the device keys in dependency order, members before the groups that sum them.
///
/// The order is deterministic (Kahn's algorithm with a sorted ready set), so two identical
/// configurations always produce byte-identical emission sequences. A cycle — including a
/// group that lists itself — is refused.
pub fn topological_order(devices: &[DeviceConfig]) -> PowerCalcResult<Vec<String>> {
    let keys: BTreeSet<&str> = devices.iter().map(|d| d.key.as_str()).collect();
    let mut indegree: BTreeMap<&str, usize> = keys.iter().map(|key| (*key, 0)).collect();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for device in devices {
        if let PowerModel::GroupSum { sources } = &device.model {
            for source in sources {
                let Some(member) = source.device_key() else {
                    continue;
                };
                if !keys.contains(member) {
                    return Err(PowerCalcError::UnknownDevice(member.to_owned()));
                }
                dependents
                    .entry(member)
                    .or_default()
                    .push(device.key.as_str());
                *indegree
                    .get_mut(device.key.as_str())
                    .expect("every device key has an indegree") += 1;
            }
        }
    }

    let mut ready: BTreeSet<&str> = indegree
        .iter()
        .filter_map(|(key, degree)| (*degree == 0).then_some(*key))
        .collect();
    let mut order = Vec::with_capacity(devices.len());
    while let Some(key) = ready.pop_first() {
        order.push(key.to_owned());
        if let Some(children) = dependents.get(key) {
            for child in children {
                let degree = indegree
                    .get_mut(*child)
                    .expect("every dependency target is a configured device");
                *degree -= 1;
                if *degree == 0 {
                    ready.insert(child);
                }
            }
        }
    }
    if order.len() != devices.len() {
        let stuck = indegree
            .iter()
            .find_map(|(key, degree)| (*degree > 0).then_some(*key))
            .unwrap_or("<unknown>");
        return Err(PowerCalcError::Cycle(stuck.to_owned()));
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ColorTempPoint, GroupSource};

    fn fixed(key: &str, path: &str) -> DeviceConfig {
        DeviceConfig::new(
            key,
            path,
            PowerModel::Fixed {
                on_watts: 10.0,
                standby_watts: 1.0,
            },
        )
    }

    #[test]
    fn a_valid_configuration_passes() {
        let config = PowerCalcConfig::new("/adapters/powercalc")
            .with_device(fixed("lamp", "/home/living/lamp"))
            .with_device(
                DeviceConfig::new(
                    "room",
                    "/home/living/switch",
                    PowerModel::GroupSum {
                        sources: vec![GroupSource::Device {
                            key: "lamp".to_owned(),
                        }],
                    },
                )
                .with_name("Living room"),
            );
        assert!(config.validate().is_ok());
        assert_eq!(
            config.device_path("lamp"),
            "/adapters/powercalc/lamp".to_owned()
        );
        assert_eq!(
            config.watched_paths(),
            vec!["/home/living/lamp", "/home/living/switch"]
        );
    }

    #[test]
    fn configuration_defaults_are_sane() {
        let config = PowerCalcConfig::default();
        assert_eq!(config.adapter_name, "powercalc");
        assert_eq!(config.owned_prefix, "/adapters/powercalc");
        assert_eq!(config.integration, IntegrationMethod::Trapezoidal);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn rejects_paths_and_keys_outside_the_rules() {
        assert!(validate_path("home/lamp").is_err());
        assert!(validate_path("/").is_err());
        assert!(validate_path("/home//lamp").is_err());
        assert!(validate_path("/home/../lamp").is_err());
        assert!(validate_path("/home/lam p").is_err());
        assert!(validate_path("/home/lamp/").is_err());
        assert!(validate_path("/home/lamp").is_ok());

        assert!(validate_key("").is_err());
        assert!(validate_key("..").is_err());
        assert!(validate_key("a/b").is_err());
        assert!(validate_key("lamp-1").is_ok());
    }

    #[test]
    fn rejects_a_source_inside_the_owned_subtree() {
        let config = PowerCalcConfig::new("/adapters/powercalc")
            .with_device(fixed("lamp", "/adapters/powercalc/other"));
        assert!(matches!(
            config.validate().unwrap_err(),
            PowerCalcError::InvalidConfig(_)
        ));
    }

    #[test]
    fn rejects_duplicate_keys_and_bad_names_and_limits() {
        let config = PowerCalcConfig::new("/adapters/powercalc")
            .with_device(fixed("lamp", "/home/a/lamp"))
            .with_device(fixed("lamp", "/home/b/lamp"));
        assert!(matches!(
            config.validate().unwrap_err(),
            PowerCalcError::DuplicateDevice(_)
        ));

        let config = PowerCalcConfig::new("/adapters/powercalc")
            .with_device(fixed("lamp", "/home/a/lamp").with_name(" padded "));
        assert!(matches!(
            config.validate().unwrap_err(),
            PowerCalcError::InvalidName(_)
        ));

        let config = PowerCalcConfig::new("/adapters/powercalc").with_max_gap_secs(-1);
        assert!(config.validate().is_err());

        let config =
            PowerCalcConfig::new("/adapters/powercalc").with_max_gap_secs(MAX_GAP_SECS_CEILING + 1);
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_a_group_that_names_an_unknown_device() {
        let config = PowerCalcConfig::new("/adapters/powercalc").with_device(DeviceConfig::new(
            "room",
            "/home/room/switch",
            PowerModel::GroupSum {
                sources: vec![GroupSource::Device {
                    key: "missing".to_owned(),
                }],
            },
        ));
        assert!(matches!(
            config.validate().unwrap_err(),
            PowerCalcError::UnknownDevice(_)
        ));
    }

    #[test]
    fn rejects_direct_and_transitive_cycles() {
        let direct = vec![DeviceConfig::new(
            "a",
            "/home/a",
            PowerModel::GroupSum {
                sources: vec![GroupSource::Device {
                    key: "a".to_owned(),
                }],
            },
        )];
        assert!(matches!(
            topological_order(&direct).unwrap_err(),
            PowerCalcError::Cycle(_)
        ));

        let mut devices = vec![
            DeviceConfig::new(
                "a",
                "/home/a",
                PowerModel::GroupSum {
                    sources: vec![GroupSource::Device {
                        key: "b".to_owned(),
                    }],
                },
            ),
            DeviceConfig::new(
                "b",
                "/home/b",
                PowerModel::GroupSum {
                    sources: vec![GroupSource::Device {
                        key: "a".to_owned(),
                    }],
                },
            ),
        ];
        assert!(topological_order(&devices).is_err());

        devices.push(fixed("c", "/home/c"));
        let mut config = PowerCalcConfig::new("/adapters/powercalc");
        config.devices = devices;
        assert!(matches!(
            config.validate().unwrap_err(),
            PowerCalcError::Cycle(_)
        ));
    }

    #[test]
    fn topological_order_puts_members_before_groups() {
        let devices = vec![
            DeviceConfig::new(
                "total",
                "/home/total",
                PowerModel::GroupSum {
                    sources: vec![GroupSource::Device {
                        key: "lamp".to_owned(),
                    }],
                },
            ),
            fixed("lamp", "/home/lamp"),
        ];
        let order = topological_order(&devices).expect("acyclic graph");
        assert_eq!(order, vec!["lamp".to_owned(), "total".to_owned()]);
    }

    #[test]
    fn rejects_unsupported_adapter_names_and_reserved_prefixes() {
        assert!(validate_adapter_name("has/slash").is_err());
        assert!(validate_adapter_name("").is_err());
        assert!(validate_adapter_name("powercalc").is_ok());
        for prefix in ["/system", "/system/bus", "/adapters"] {
            let config = PowerCalcConfig::new(prefix);
            assert!(config.validate().is_err(), "{prefix} must be reserved");
        }
    }

    #[test]
    fn colour_temperature_models_are_validated_with_the_device() {
        let config = PowerCalcConfig::new("/adapters/powercalc").with_device(DeviceConfig::new(
            "bulb",
            "/home/bulb",
            PowerModel::ColorTempLut {
                points: vec![ColorTempPoint {
                    kelvin: 500,
                    min_watts: 1.0,
                    max_watts: 2.0,
                }],
                standby_watts: 0.0,
            },
        ));
        assert!(config.validate().is_err());
    }
}
