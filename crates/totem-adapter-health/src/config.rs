//! Declarative configuration for the smart-home health adapter.
//!
//! The configuration is deliberately explicit: this adapter observes nothing by accident.
//! Battery metadata, watched Things, audited Flow targets and Room lists are all named by
//! the operator, and every collection has a hard cap so a bad configuration cannot make the
//! adapter subscribe or allocate without bound.
//!
//! Validation runs once, before anything is mounted. It checks that
//!
//! - `owned_prefix` is a valid, non-root Totem path outside the reserved system trees,
//! - every configured path is a valid absolute Totem path of bounded length,
//! - no battery or watch entry is declared twice,
//! - every identifier and display name is printable and bounded,
//! - every threshold is finite and inside its documented range, and
//! - the total number of audited references stays inside a hard cap.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use totem_adapter_sdk::totem_core::Path;

use crate::error::{HealthError, HealthResult};

/// Default path prefix owned by the health adapter.
pub const DEFAULT_OWNED_PREFIX: &str = "/adapters/health";

/// Default low-battery threshold in percent.
pub const DEFAULT_LOW_BATTERY_PERCENT: f64 = 20.0;

/// Default silence after which a watched Thing is considered stale (24 hours).
pub const DEFAULT_STALE_AFTER_SECS: u64 = 86_400;

/// Default period of the evaluation loop, in milliseconds.
pub const DEFAULT_EVALUATE_INTERVAL_MS: u64 = 30_000;

/// Maximum accepted silence threshold (365 days).
pub const MAX_STALE_AFTER_SECS: u64 = 365 * 24 * 60 * 60;

/// Maximum accepted evaluation period, in milliseconds (1 hour).
pub const MAX_EVALUATE_INTERVAL_MS: u64 = 60 * 60 * 1_000;

/// Maximum number of configured or auto-discovered batteries.
pub const MAX_BATTERIES: usize = 1_024;

/// Maximum number of explicitly watched Things.
pub const MAX_WATCHED_THINGS: usize = 4_096;

/// Maximum number of audited Flows.
pub const MAX_AUDIT_FLOWS: usize = 256;

/// Maximum number of audited Rooms.
pub const MAX_AUDIT_ROOMS: usize = 256;

/// Maximum number of Thing paths one audited Flow or Room may list.
pub const MAX_AUDITED_PATHS: usize = 4_096;

/// Maximum number of tracked time-in-state Things.
pub const MAX_STATE_TRACKERS: usize = 1_024;

/// Maximum number of time-in-state milestones.
pub const MAX_TIME_IN_STATE_MILESTONES: usize = 32;

/// Maximum length of a display name.
pub const MAX_NAME_LEN: usize = 128;

/// Maximum length of an identifier.
pub const MAX_ID_LEN: usize = 128;

/// Maximum length of any configured Totem path.
pub const MAX_PATH_LEN: usize = 512;

/// Maximum length of a battery type label.
pub const MAX_BATTERY_TYPE_LEN: usize = 32;

/// Maximum number of battery cells one configured device may hold.
pub const MAX_BATTERY_QUANTITY: u32 = 64;

/// Default milestones for `health.time_in_state@1` (5 minutes, 1 hour, 1 day).
pub const DEFAULT_TIME_IN_STATE_MILESTONES_SECS: [u64; 3] = [300, 3_600, 86_400];

/// Root prefix the adapter never claims as its own.
///
/// `/adapters` itself is rejected separately: every adapter owns a child of it, but no adapter
/// may claim the whole tree.
const RESERVED_PREFIXES: [&str; 1] = ["/system"];

/// Configuration for one battery-powered Thing.
#[derive(Debug, Clone, PartialEq)]
pub struct BatteryConfig {
    /// Thing path that publishes `battery@1`.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Battery chemistry or cell label, for example `CR2032`, `AA` or `AAA`.
    pub battery_type: String,
    /// Number of cells the device needs.
    pub quantity: u32,
    /// RFC 3339 timestamp of the last replacement, if known.
    pub last_replaced_iso: Option<String>,
    /// Per-device low-battery threshold in percent; `None` uses the adapter default.
    pub low_threshold_percent: Option<f64>,
    /// Per-device silence threshold in seconds; `None` uses the adapter default.
    pub stale_after_secs: Option<u64>,
}

impl BatteryConfig {
    /// Creates a battery entry for `path`.
    pub fn new(
        path: impl Into<String>,
        name: impl Into<String>,
        battery_type: impl Into<String>,
        quantity: u32,
    ) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            battery_type: battery_type.into(),
            quantity,
            last_replaced_iso: None,
            low_threshold_percent: None,
            stale_after_secs: None,
        }
    }

    /// Records the RFC 3339 timestamp of the last replacement.
    pub fn with_last_replaced_iso(mut self, iso: impl Into<String>) -> Self {
        self.last_replaced_iso = Some(iso.into());
        self
    }

    /// Overrides the low-battery threshold for this device.
    pub fn with_low_threshold_percent(mut self, percent: f64) -> Self {
        self.low_threshold_percent = Some(percent);
        self
    }

    /// Overrides the stale-silence threshold for this device.
    pub fn with_stale_after_secs(mut self, secs: u64) -> Self {
        self.stale_after_secs = Some(secs);
        self
    }
}

/// Configuration for one explicitly watched Thing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchConfig {
    /// Thing path whose activity resets the silence timer.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
    /// Silence threshold in seconds; `None` uses the adapter default.
    pub stale_after_secs: Option<u64>,
}

impl WatchConfig {
    /// Creates a watch entry for `path`.
    pub fn new(path: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            stale_after_secs: None,
        }
    }

    /// Overrides the stale-silence threshold for this Thing.
    pub fn with_stale_after_secs(mut self, secs: u64) -> Self {
        self.stale_after_secs = Some(secs);
        self
    }
}

/// One Flow whose target paths are audited against the live PathTree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFlowConfig {
    /// Stable Flow identifier.
    pub id: String,
    /// Human-readable Flow name.
    pub name: String,
    /// Thing paths the Flow is expected to target.
    pub target_paths: Vec<String>,
}

impl AuditFlowConfig {
    /// Creates an audited Flow with no targets.
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            target_paths: Vec::new(),
        }
    }

    /// Sets the Flow's expected target paths.
    pub fn with_target_paths<I, T>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        self.target_paths = paths.into_iter().map(Into::into).collect();
        self
    }
}

/// One Room whose device list is audited against the live PathTree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRoomConfig {
    /// Stable Room identifier.
    pub id: String,
    /// Human-readable Room name.
    pub name: String,
    /// Thing paths the Room claims.
    pub device_paths: Vec<String>,
}

impl AuditRoomConfig {
    /// Creates an audited Room with no devices.
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            device_paths: Vec::new(),
        }
    }

    /// Sets the Room's claimed Thing paths.
    pub fn with_device_paths<I, T>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        self.device_paths = paths.into_iter().map(Into::into).collect();
        self
    }
}

/// One Thing whose current binary/state value is timed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateTrackerConfig {
    /// Thing path to track.
    pub path: String,
    /// Human-readable display name.
    pub name: String,
}

impl StateTrackerConfig {
    /// Creates a time-in-state tracker for `path`.
    pub fn new(path: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
        }
    }
}

/// Everything the health adapter will observe, audit and publish.
#[derive(Debug, Clone, PartialEq)]
pub struct HealthConfig {
    /// Adapter name; must be a single valid path segment.
    pub adapter_name: String,
    /// Subtree every health Thing lives under.
    pub owned_prefix: String,
    /// Global low-battery threshold in percent.
    pub low_battery_percent: f64,
    /// Global silence threshold in seconds.
    pub stale_after_secs: u64,
    /// Period of the evaluation loop, in milliseconds.
    pub evaluate_interval_ms: u64,
    /// Milestones at which `health.time_in_state@1` is republished.
    pub time_in_state_milestones_secs: Vec<u64>,
    /// Configured batteries, with metadata for the shopping list.
    pub batteries: Vec<BatteryConfig>,
    /// Explicitly watched Things.
    pub watches: Vec<WatchConfig>,
    /// Flows whose targets are audited.
    pub audit_flows: Vec<AuditFlowConfig>,
    /// Rooms whose device lists are audited.
    pub audit_rooms: Vec<AuditRoomConfig>,
    /// Things whose current state is timed.
    pub state_trackers: Vec<StateTrackerConfig>,
    /// Path prefixes excluded from the unroomed-Thing report.
    pub audit_ignore_prefixes: Vec<String>,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self::new(DEFAULT_OWNED_PREFIX)
    }
}

impl HealthConfig {
    /// Creates an empty configuration owning `owned_prefix`.
    pub fn new(owned_prefix: impl Into<String>) -> Self {
        Self {
            adapter_name: "health".to_owned(),
            owned_prefix: owned_prefix.into(),
            low_battery_percent: DEFAULT_LOW_BATTERY_PERCENT,
            stale_after_secs: DEFAULT_STALE_AFTER_SECS,
            evaluate_interval_ms: DEFAULT_EVALUATE_INTERVAL_MS,
            time_in_state_milestones_secs: DEFAULT_TIME_IN_STATE_MILESTONES_SECS.to_vec(),
            batteries: Vec::new(),
            watches: Vec::new(),
            audit_flows: Vec::new(),
            audit_rooms: Vec::new(),
            state_trackers: Vec::new(),
            audit_ignore_prefixes: vec!["/system".to_owned(), "/adapters".to_owned()],
        }
    }

    /// Overrides the adapter name (and therefore its `/adapters/<name>` principal).
    pub fn with_adapter_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Overrides the global low-battery threshold.
    pub fn with_low_battery_percent(mut self, percent: f64) -> Self {
        self.low_battery_percent = percent;
        self
    }

    /// Overrides the global silence threshold.
    pub fn with_stale_after_secs(mut self, secs: u64) -> Self {
        self.stale_after_secs = secs;
        self
    }

    /// Overrides the evaluation period.
    pub fn with_evaluate_interval_ms(mut self, ms: u64) -> Self {
        self.evaluate_interval_ms = ms;
        self
    }

    /// Replaces the time-in-state milestones.
    pub fn with_time_in_state_milestones_secs<I>(mut self, milestones: I) -> Self
    where
        I: IntoIterator<Item = u64>,
    {
        self.time_in_state_milestones_secs = milestones.into_iter().collect();
        self
    }

    /// Adds a battery entry.
    pub fn with_battery(mut self, battery: BatteryConfig) -> Self {
        self.batteries.push(battery);
        self
    }

    /// Adds an explicitly watched Thing.
    pub fn with_watch(mut self, watch: WatchConfig) -> Self {
        self.watches.push(watch);
        self
    }

    /// Adds an audited Flow.
    pub fn with_audit_flow(mut self, flow: AuditFlowConfig) -> Self {
        self.audit_flows.push(flow);
        self
    }

    /// Adds an audited Room.
    pub fn with_audit_room(mut self, room: AuditRoomConfig) -> Self {
        self.audit_rooms.push(room);
        self
    }

    /// Adds a time-in-state tracker.
    pub fn with_state_tracker(mut self, tracker: StateTrackerConfig) -> Self {
        self.state_trackers.push(tracker);
        self
    }

    /// Replaces the prefixes excluded from the unroomed report.
    pub fn with_audit_ignore_prefixes<I, T>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        self.audit_ignore_prefixes = prefixes.into_iter().map(Into::into).collect();
        self
    }

    /// Validates every bound and cross-entry rule.
    ///
    /// # Errors
    ///
    /// Returns the first violation: an unusable prefix, an invalid path, a duplicate entry,
    /// an out-of-range number, an oversized collection or an unparseable `last_replaced_iso`.
    pub fn validate(&self) -> HealthResult<()> {
        validate_identifier("adapter_name", &self.adapter_name)?;
        validate_prefix(&self.owned_prefix)?;
        validate_percent("low_battery_percent", self.low_battery_percent)?;
        validate_stale_after(self.stale_after_secs)?;
        validate_evaluate_interval(self.evaluate_interval_ms)?;
        validate_milestones(&self.time_in_state_milestones_secs)?;

        check_cap("batteries", self.batteries.len(), MAX_BATTERIES)?;
        check_cap("watched Things", self.watches.len(), MAX_WATCHED_THINGS)?;
        check_cap("audited Flows", self.audit_flows.len(), MAX_AUDIT_FLOWS)?;
        check_cap("audited Rooms", self.audit_rooms.len(), MAX_AUDIT_ROOMS)?;
        check_cap(
            "time-in-state trackers",
            self.state_trackers.len(),
            MAX_STATE_TRACKERS,
        )?;

        let mut battery_paths = BTreeSet::new();
        for battery in &self.batteries {
            validate_path("battery path", &battery.path)?;
            validate_name("battery name", &battery.name)?;
            validate_battery_type(&battery.battery_type)?;
            if battery.quantity == 0 || battery.quantity > MAX_BATTERY_QUANTITY {
                return Err(HealthError::OutOfRange {
                    field: "battery quantity",
                    value: f64::from(battery.quantity),
                    min: 1.0,
                    max: f64::from(MAX_BATTERY_QUANTITY),
                });
            }
            if let Some(threshold) = battery.low_threshold_percent {
                validate_percent("battery low_threshold_percent", threshold)?;
            }
            if let Some(stale) = battery.stale_after_secs {
                validate_stale_after(stale)?;
            }
            if let Some(iso) = &battery.last_replaced_iso {
                parse_timestamp(iso)?;
            }
            if !battery_paths.insert(battery.path.clone()) {
                return Err(HealthError::Duplicate {
                    what: "battery path",
                    value: battery.path.clone(),
                });
            }
        }

        let mut watch_paths = BTreeSet::new();
        for watch in &self.watches {
            validate_path("watch path", &watch.path)?;
            validate_name("watch name", &watch.name)?;
            if let Some(stale) = watch.stale_after_secs {
                validate_stale_after(stale)?;
            }
            if !watch_paths.insert(watch.path.clone()) {
                return Err(HealthError::Duplicate {
                    what: "watch path",
                    value: watch.path.clone(),
                });
            }
        }

        let mut flow_ids = BTreeSet::new();
        let mut audited_paths = 0usize;
        for flow in &self.audit_flows {
            validate_identifier("flow id", &flow.id)?;
            validate_name("flow name", &flow.name)?;
            if !flow_ids.insert(flow.id.clone()) {
                return Err(HealthError::Duplicate {
                    what: "flow id",
                    value: flow.id.clone(),
                });
            }
            audited_paths = audited_paths.saturating_add(flow.target_paths.len());
            validate_path_list("flow target", &flow.target_paths)?;
        }

        let mut room_ids = BTreeSet::new();
        for room in &self.audit_rooms {
            validate_identifier("room id", &room.id)?;
            validate_name("room name", &room.name)?;
            if !room_ids.insert(room.id.clone()) {
                return Err(HealthError::Duplicate {
                    what: "room id",
                    value: room.id.clone(),
                });
            }
            audited_paths = audited_paths.saturating_add(room.device_paths.len());
            validate_path_list("room device", &room.device_paths)?;
        }
        check_cap("audited path references", audited_paths, MAX_AUDITED_PATHS)?;

        let mut tracker_paths = BTreeSet::new();
        for tracker in &self.state_trackers {
            validate_path("state tracker path", &tracker.path)?;
            validate_name("state tracker name", &tracker.name)?;
            if !tracker_paths.insert(tracker.path.clone()) {
                return Err(HealthError::Duplicate {
                    what: "state tracker path",
                    value: tracker.path.clone(),
                });
            }
        }

        let mut ignore_prefixes = BTreeSet::new();
        for prefix in &self.audit_ignore_prefixes {
            validate_path("audit ignore prefix", prefix)?;
            if !ignore_prefixes.insert(prefix.clone()) {
                return Err(HealthError::Duplicate {
                    what: "audit ignore prefix",
                    value: prefix.clone(),
                });
            }
        }

        Ok(())
    }

    /// Parses one battery's `last_replaced_iso` into UTC.
    ///
    /// # Errors
    ///
    /// Returns [`HealthError::Config`] when the timestamp is not RFC 3339.
    pub fn parse_last_replaced(battery: &BatteryConfig) -> HealthResult<Option<DateTime<Utc>>> {
        battery
            .last_replaced_iso
            .as_deref()
            .map(parse_timestamp)
            .transpose()
    }
}

/// Validates a non-empty printable display name.
pub fn validate_name(field: &'static str, value: &str) -> HealthResult<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_NAME_LEN || trimmed.chars().any(char::is_control) {
        return Err(HealthError::InvalidName(format!(
            "{field} must be 1..={MAX_NAME_LEN} printable characters"
        )));
    }
    Ok(())
}

/// Validates a single path segment identifier.
pub fn validate_identifier(field: &'static str, value: &str) -> HealthResult<()> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ID_LEN
        || trimmed.contains('/')
        || trimmed.chars().any(char::is_control)
    {
        return Err(HealthError::InvalidName(format!(
            "{field} must be 1..={MAX_ID_LEN} printable characters without '/'"
        )));
    }
    Ok(())
}

fn validate_battery_type(value: &str) -> HealthResult<()> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_BATTERY_TYPE_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(HealthError::InvalidName(format!(
            "battery type must be 1..={MAX_BATTERY_TYPE_LEN} printable characters"
        )));
    }
    Ok(())
}

fn validate_prefix(value: &str) -> HealthResult<()> {
    let path = validate_path("owned_prefix", value)?;
    let raw = path.as_str();
    if raw == "/" {
        return Err(HealthError::Config(
            "owned_prefix must not be the root path".to_owned(),
        ));
    }
    if raw == "/adapters" {
        return Err(HealthError::Config(
            "owned_prefix must not be the shared '/adapters' root".to_owned(),
        ));
    }
    for reserved in RESERVED_PREFIXES {
        if raw == reserved || raw.starts_with(&format!("{reserved}/")) {
            return Err(HealthError::Config(format!(
                "owned_prefix '{raw}' is inside the reserved tree '{reserved}'"
            )));
        }
    }
    Ok(())
}

fn validate_path(_field: &'static str, value: &str) -> HealthResult<Path> {
    if value.len() > MAX_PATH_LEN {
        return Err(HealthError::InvalidPath {
            path: value.to_owned(),
            reason: format!("longer than {MAX_PATH_LEN} bytes"),
        });
    }
    if value.chars().any(char::is_control) {
        return Err(HealthError::InvalidPath {
            path: value.to_owned(),
            reason: "contains a control character".to_owned(),
        });
    }
    Path::new(value).map_err(|err| HealthError::InvalidPath {
        path: value.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_path_list(field: &'static str, paths: &[String]) -> HealthResult<()> {
    check_cap(field, paths.len(), MAX_AUDITED_PATHS)?;
    let mut seen = BTreeSet::new();
    for path in paths {
        validate_path(field, path)?;
        if !seen.insert(path.clone()) {
            return Err(HealthError::Duplicate {
                what: "audited path",
                value: path.clone(),
            });
        }
    }
    Ok(())
}

fn validate_percent(field: &'static str, value: f64) -> HealthResult<()> {
    if !value.is_finite() {
        return Err(HealthError::NotFinite { field });
    }
    if !(0.0..=100.0).contains(&value) {
        return Err(HealthError::OutOfRange {
            field,
            value,
            min: 0.0,
            max: 100.0,
        });
    }
    Ok(())
}

fn validate_stale_after(value: u64) -> HealthResult<()> {
    if value == 0 || value > MAX_STALE_AFTER_SECS {
        return Err(HealthError::OutOfRange {
            field: "stale_after_secs",
            value: value as f64,
            min: 1.0,
            max: MAX_STALE_AFTER_SECS as f64,
        });
    }
    Ok(())
}

fn validate_evaluate_interval(value: u64) -> HealthResult<()> {
    if value == 0 || value > MAX_EVALUATE_INTERVAL_MS {
        return Err(HealthError::OutOfRange {
            field: "evaluate_interval_ms",
            value: value as f64,
            min: 1.0,
            max: MAX_EVALUATE_INTERVAL_MS as f64,
        });
    }
    Ok(())
}

fn validate_milestones(milestones: &[u64]) -> HealthResult<()> {
    check_cap(
        "time-in-state milestones",
        milestones.len(),
        MAX_TIME_IN_STATE_MILESTONES,
    )?;
    let mut seen = BTreeSet::new();
    for milestone in milestones {
        if *milestone == 0 || *milestone > MAX_STALE_AFTER_SECS {
            return Err(HealthError::OutOfRange {
                field: "time_in_state_milestone_secs",
                value: *milestone as f64,
                min: 1.0,
                max: MAX_STALE_AFTER_SECS as f64,
            });
        }
        if !seen.insert(*milestone) {
            return Err(HealthError::Duplicate {
                what: "time-in-state milestone",
                value: milestone.to_string(),
            });
        }
    }
    Ok(())
}

fn check_cap(what: &'static str, actual: usize, max: usize) -> HealthResult<()> {
    if actual > max {
        return Err(HealthError::TooMany { what, actual, max });
    }
    Ok(())
}

fn parse_timestamp(value: &str) -> HealthResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|parsed| parsed.with_timezone(&Utc))
        .map_err(|err| {
            HealthError::Config(format!(
                "last_replaced_iso '{value}' is not RFC 3339: {err}"
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_config() -> HealthConfig {
        HealthConfig::new("/adapters/health").with_battery(BatteryConfig::new(
            "/home/hallway/sensor",
            "Hallway Sensor",
            "CR2032",
            1,
        ))
    }

    #[test]
    fn default_config_is_valid() {
        HealthConfig::default().validate().expect("defaults valid");
    }

    #[test]
    fn root_and_reserved_prefixes_are_rejected() {
        assert!(HealthConfig::new("/").validate().is_err());
        assert!(HealthConfig::new("/system/health").validate().is_err());
        assert!(HealthConfig::new("/adapters").validate().is_err());
    }

    #[test]
    fn duplicate_paths_are_rejected() {
        let config =
            good_config().with_battery(BatteryConfig::new("/home/hallway/sensor", "Copy", "AA", 2));
        assert!(matches!(
            config.validate(),
            Err(HealthError::Duplicate { .. })
        ));
    }

    #[test]
    fn thresholds_are_bounded() {
        assert!(HealthConfig::new("/adapters/health")
            .with_low_battery_percent(20.1)
            .with_low_battery_percent(101.0)
            .validate()
            .is_err());
        assert!(HealthConfig::new("/adapters/health")
            .with_stale_after_secs(0)
            .validate()
            .is_err());
    }

    #[test]
    fn last_replaced_must_be_rfc3339() {
        let bad = good_config().with_battery(
            BatteryConfig::new("/home/kitchen/sensor", "Kitchen", "AAA", 3)
                .with_last_replaced_iso("yesterday"),
        );
        assert!(bad.validate().is_err());

        let good = good_config().with_battery(
            BatteryConfig::new("/home/kitchen/sensor", "Kitchen", "AAA", 3)
                .with_last_replaced_iso("2026-01-02T03:04:05Z"),
        );
        good.validate().expect("valid timestamp");
        assert_eq!(
            HealthConfig::parse_last_replaced(&good.batteries[1])
                .expect("parsed")
                .map(|at| at.to_rfc3339()),
            Some("2026-01-02T03:04:05+00:00".to_owned())
        );
    }

    #[test]
    fn oversized_collections_are_rejected() {
        let mut config = HealthConfig::new("/adapters/health");
        config.batteries = (0..=MAX_BATTERIES)
            .map(|index| {
                BatteryConfig::new(
                    format!("/home/battery/{index}"),
                    format!("Battery {index}"),
                    "AA",
                    1,
                )
            })
            .collect();
        assert!(matches!(
            config.validate(),
            Err(HealthError::TooMany { .. })
        ));
    }
}
