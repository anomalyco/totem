//! Declarative configuration for the alarm panel adapter and its cross-field validation.
//!
//! The configuration contains no plaintext PIN. A [`AlarmUserConfig`] carries a [`PinHash`]
//! derived by the operator from a code that never enters this crate's configuration, logs or
//! diagnostics. Sensor and target paths are validated before anything is mounted, so a
//! mistyped path fails at startup instead of silently watching nothing.
//!
//! This module is pure: no clock, no I/O, no locks and no async.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use wrath_adapter_sdk::wrath_core::{Path, PrincipalId};

use crate::error::{AlarmError, AlarmResult};
use crate::pin::PinHash;

/// Maximum length of a display name.
pub const MAX_NAME_LEN: usize = 128;

/// Maximum length of a configured path.
pub const MAX_PATH_LEN: usize = 256;

/// Maximum number of watched sensors.
pub const MAX_SENSORS: usize = 128;

/// Maximum number of user code slots.
pub const MAX_USERS: usize = 32;

/// Maximum number of siren or notification targets of one kind.
pub const MAX_TARGETS: usize = 16;

/// Default exit delay, in seconds.
pub const DEFAULT_EXIT_DELAY_SECS: u32 = 60;

/// Default entry delay, in seconds.
pub const DEFAULT_ENTRY_DELAY_SECS: u32 = 30;

/// Hard ceiling for a configured exit delay, in seconds (10 minutes).
pub const MAX_EXIT_DELAY_SECS: u32 = 600;

/// Hard ceiling for a configured entry delay, in seconds (10 minutes).
pub const MAX_ENTRY_DELAY_SECS: u32 = 600;

/// Default failed-attempt budget before a slot and the global throttle lock out.
pub const DEFAULT_LOCKOUT_FAILURES: u8 = 5;

/// Default lockout duration, in seconds (5 minutes).
pub const DEFAULT_LOCKOUT_SECS: u32 = 300;

/// Lowest accepted failed-attempt budget.
pub const MIN_LOCKOUT_FAILURES: u8 = 1;

/// Highest accepted failed-attempt budget.
pub const MAX_LOCKOUT_FAILURES: u8 = 10;

/// Lowest accepted lockout duration, in seconds.
pub const MIN_LOCKOUT_SECS: u32 = 30;

/// Highest accepted lockout duration, in seconds (1 hour).
pub const MAX_LOCKOUT_SECS: u32 = 3_600;

/// Default tolerated difference, in seconds, between a tick's `emitted_at` and wall-clock time.
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: i64 = 300;

/// Hard ceiling for a configured clock-skew window, in seconds (1 day).
pub const MAX_CLOCK_SKEW_SECS: i64 = 86_400;

/// Path roots this adapter must never claim as its `owned_prefix`.
const RESERVED_PREFIXES: [&str; 2] = ["/system", "/adapters"];

/// What a watched sensor reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorKind {
    /// A dry contact: `open` true means the door/window is ajar.
    Contact,
    /// A motion detector.
    Motion,
    /// An occupancy or presence detector.
    Occupancy,
    /// A smoke detector (24-hour safety).
    Smoke,
    /// A water or gas leak detector (24-hour safety).
    Leak,
    /// A carbon-monoxide detector (24-hour safety).
    Co,
}

impl SensorKind {
    /// The Wrath schema name a sensor of this kind emits.
    pub const fn schema_name(self) -> &'static str {
        match self {
            Self::Contact => "contact@1",
            Self::Motion => "motion@1",
            Self::Occupancy => "occupancy@1",
            Self::Smoke => "smoke@1",
            Self::Leak => "leak@1",
            Self::Co => "co@1",
        }
    }

    /// Returns true for a 24-hour safety detector that must alarm regardless of arm mode.
    pub const fn is_hazard(self) -> bool {
        matches!(self, Self::Smoke | Self::Leak | Self::Co)
    }

    /// Returns true for a dry contact sensor.
    pub const fn is_contact(self) -> bool {
        matches!(self, Self::Contact)
    }

    /// Human-readable wire name used in fixed event reasons.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Contact => "contact",
            Self::Motion => "motion",
            Self::Occupancy => "occupancy",
            Self::Smoke => "smoke",
            Self::Leak => "leak",
            Self::Co => "co",
        }
    }
}

/// Where a sensor sits in the protected area.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZoneKind {
    /// Doors and windows on the boundary; active in every armed mode.
    Perimeter,
    /// Interior motion and presence; ignored in home/night modes.
    Interior,
    /// Smoke, leak and CO; active in every mode, including disarmed.
    TwentyFourHourSafety,
}

impl ZoneKind {
    /// Human-readable wire name.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Perimeter => "perimeter",
            Self::Interior => "interior",
            Self::TwentyFourHourSafety => "24h_safety",
        }
    }
}

/// One watched sensor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmSensorConfig {
    /// Absolute Thing path the sensor adapter owns.
    pub path: String,
    /// Human-readable name, used only in diagnostics.
    pub name: String,
    /// What the sensor reports.
    pub kind: SensorKind,
    /// Which protected zone the sensor belongs to.
    pub zone: ZoneKind,
    /// Flip a normally-closed contact's raw `open` flag before the reducer sees it.
    pub invert: bool,
}

impl AlarmSensorConfig {
    /// Creates a sensor bound to a perimeter or interior zone.
    pub fn new(
        path: impl Into<String>,
        name: impl Into<String>,
        kind: SensorKind,
        zone: ZoneKind,
    ) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            kind,
            zone,
            invert: false,
        }
    }

    /// Flips the raw `open` interpretation for a normally-closed contact.
    pub fn inverted(mut self) -> Self {
        self.invert = true;
        self
    }

    /// Validates this sensor's own fields.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid path or name, or for a hazard detector configured
    /// outside the 24-hour safety zone.
    pub fn validate(&self) -> AlarmResult<()> {
        parse_path(&self.path)?;
        validate_name(&self.name)?;
        if self.kind.is_hazard() && self.zone != ZoneKind::TwentyFourHourSafety {
            return Err(AlarmError::InvalidZone {
                path: self.path.clone(),
                kind: self.kind.wire_name(),
                zone: self.zone.wire_name(),
            });
        }
        Ok(())
    }
}

/// One user code slot.
#[derive(Clone, PartialEq, Eq)]
pub struct AlarmUserConfig {
    /// Slot number, unique per configuration. Slot `0` is reserved for the global throttle.
    pub slot: u8,
    /// Human-readable name, used only in diagnostics.
    pub name: String,
    /// Salted verifier; the plaintext code is never stored here.
    pub pin: PinHash,
    /// Whether this user may arm the panel.
    pub can_arm: bool,
    /// Whether this user may disarm, bypass or silence the panel.
    pub can_disarm: bool,
    /// Whether this user may trigger panic.
    pub can_panic: bool,
}

impl AlarmUserConfig {
    /// Creates a fully-permitted user slot.
    pub fn new(slot: u8, name: impl Into<String>, pin: PinHash) -> Self {
        Self {
            slot,
            name: name.into(),
            pin,
            can_arm: true,
            can_disarm: true,
            can_panic: true,
        }
    }

    /// Restricts which actions this user may perform.
    pub fn with_permissions(mut self, can_arm: bool, can_disarm: bool, can_panic: bool) -> Self {
        self.can_arm = can_arm;
        self.can_disarm = can_disarm;
        self.can_panic = can_panic;
        self
    }

    /// Validates this user's own fields.
    ///
    /// # Errors
    ///
    /// Returns an error for a reserved or out-of-range slot, an invalid name, or a structurally
    /// invalid stored PIN hash.
    pub fn validate(&self) -> AlarmResult<()> {
        if self.slot == 0 || usize::from(self.slot) > MAX_USERS {
            return Err(AlarmError::OutOfRange {
                field: "user slot",
                value: i64::from(self.slot),
                min: 1,
                max: MAX_USERS as i64,
            });
        }
        validate_name(&self.name)?;
        self.pin.validate().map_err(AlarmError::InvalidPinHash)?;
        Ok(())
    }
}

impl std::fmt::Debug for AlarmUserConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlarmUserConfig")
            .field("slot", &self.slot)
            .field("name", &self.name)
            .field("pin", &self.pin)
            .field("can_arm", &self.can_arm)
            .field("can_disarm", &self.can_disarm)
            .field("can_panic", &self.can_panic)
            .finish()
    }
}

/// Exit and entry delays, both in whole seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelayConfig {
    /// Time between an arm request and the armed mode.
    pub exit_secs: u32,
    /// Time between a perimeter zone opening and the triggered mode.
    pub entry_secs: u32,
}

impl Default for DelayConfig {
    fn default() -> Self {
        Self {
            exit_secs: DEFAULT_EXIT_DELAY_SECS,
            entry_secs: DEFAULT_ENTRY_DELAY_SECS,
        }
    }
}

impl DelayConfig {
    /// Creates a delay configuration.
    pub const fn new(exit_secs: u32, entry_secs: u32) -> Self {
        Self {
            exit_secs,
            entry_secs,
        }
    }

    /// Validates both delays against their hard ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`AlarmError::OutOfRange`] when a delay exceeds its ceiling.
    pub fn validate(&self) -> AlarmResult<()> {
        if self.exit_secs > MAX_EXIT_DELAY_SECS {
            return Err(AlarmError::OutOfRange {
                field: "exit delay",
                value: i64::from(self.exit_secs),
                min: 0,
                max: i64::from(MAX_EXIT_DELAY_SECS),
            });
        }
        if self.entry_secs > MAX_ENTRY_DELAY_SECS {
            return Err(AlarmError::OutOfRange {
                field: "entry delay",
                value: i64::from(self.entry_secs),
                min: 0,
                max: i64::from(MAX_ENTRY_DELAY_SECS),
            });
        }
        Ok(())
    }
}

/// Failed-attempt throttle shared by every user code slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutPolicy {
    /// Consecutive failures allowed before a slot and the global throttle lock out.
    pub max_failures: u8,
    /// Lockout duration, in seconds.
    pub lockout_secs: u32,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        Self {
            max_failures: DEFAULT_LOCKOUT_FAILURES,
            lockout_secs: DEFAULT_LOCKOUT_SECS,
        }
    }
}

impl LockoutPolicy {
    /// Creates a lockout policy.
    pub const fn new(max_failures: u8, lockout_secs: u32) -> Self {
        Self {
            max_failures,
            lockout_secs,
        }
    }

    /// Validates the failure budget and lockout duration.
    ///
    /// # Errors
    ///
    /// Returns [`AlarmError::OutOfRange`] outside the accepted ranges.
    pub fn validate(&self) -> AlarmResult<()> {
        if !(MIN_LOCKOUT_FAILURES..=MAX_LOCKOUT_FAILURES).contains(&self.max_failures) {
            return Err(AlarmError::OutOfRange {
                field: "lockout failures",
                value: i64::from(self.max_failures),
                min: i64::from(MIN_LOCKOUT_FAILURES),
                max: i64::from(MAX_LOCKOUT_FAILURES),
            });
        }
        if !(MIN_LOCKOUT_SECS..=MAX_LOCKOUT_SECS).contains(&self.lockout_secs) {
            return Err(AlarmError::OutOfRange {
                field: "lockout seconds",
                value: i64::from(self.lockout_secs),
                min: i64::from(MIN_LOCKOUT_SECS),
                max: i64::from(MAX_LOCKOUT_SECS),
            });
        }
        Ok(())
    }
}

/// Everything the alarm adapter will mount, watch and control.
#[derive(Debug, Clone)]
pub struct AlarmConfig {
    /// Adapter name; must be a single valid path segment.
    pub adapter_name: String,
    #[cfg(feature = "host")]
    /// Private runtime checkpoint in the hub's data directory, when configured.
    pub state_file: Option<std::path::PathBuf>,
    /// Subtree the panel Thing and its facts live under.
    pub owned_prefix: String,
    /// Path of the security panel Thing.
    pub panel_path: String,
    /// Sensors the panel watches.
    pub sensors: Vec<AlarmSensorConfig>,
    /// User code slots.
    pub users: Vec<AlarmUserConfig>,
    /// Exit and entry delays.
    pub delays: DelayConfig,
    /// Failed-PIN throttle.
    pub lockout: LockoutPolicy,
    /// Optional `switch@1` targets switched on when triggered and off when disarmed.
    pub siren_targets: Vec<String>,
    /// Optional `notify.send.request@1` targets notified on a trigger.
    pub notify_targets: Vec<String>,
    /// Allows an explicit `force_arm` request to arm past an open contact.
    pub allow_force_arm: bool,
    /// Allows an explicit `bypass_open_sensors` request to arm past an open contact.
    pub allow_bypass_open_sensors: bool,
    /// Requires a valid PIN to arm.
    pub require_pin_to_arm: bool,
    /// Requires a valid PIN to disarm, bypass or silence.
    pub require_pin_to_disarm: bool,
    /// Requires a valid PIN to trigger panic.
    pub require_pin_to_panic: bool,
    /// Tolerated difference between a tick's `emitted_at` and wall-clock time.
    pub max_clock_skew_secs: i64,
}

impl Default for AlarmConfig {
    fn default() -> Self {
        Self {
            adapter_name: "alarm".to_owned(),
            #[cfg(feature = "host")]
            state_file: None,
            owned_prefix: "/security".to_owned(),
            panel_path: "/security/panel".to_owned(),
            sensors: Vec::new(),
            users: Vec::new(),
            delays: DelayConfig::default(),
            lockout: LockoutPolicy::default(),
            siren_targets: Vec::new(),
            notify_targets: Vec::new(),
            allow_force_arm: false,
            allow_bypass_open_sensors: false,
            require_pin_to_arm: false,
            require_pin_to_disarm: false,
            require_pin_to_panic: false,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        }
    }
}

impl AlarmConfig {
    /// Creates a configuration owning `owned_prefix` with the default panel path there.
    pub fn new(owned_prefix: impl Into<String>) -> Self {
        let prefix = owned_prefix.into();
        let panel_path = if prefix == "/" {
            "/security-panel".to_owned()
        } else {
            format!("{prefix}/panel")
        };
        Self {
            owned_prefix: prefix,
            panel_path,
            ..Self::default()
        }
    }

    /// Overrides the adapter name.
    pub fn with_adapter_name(mut self, name: impl Into<String>) -> Self {
        self.adapter_name = name.into();
        self
    }

    /// Overrides the panel path.
    pub fn with_panel_path(mut self, path: impl Into<String>) -> Self {
        self.panel_path = path.into();
        self
    }

    /// Adds a watched sensor.
    pub fn with_sensor(mut self, sensor: AlarmSensorConfig) -> Self {
        self.sensors.push(sensor);
        self
    }

    /// Adds a user code slot.
    pub fn with_user(mut self, user: AlarmUserConfig) -> Self {
        self.users.push(user);
        self
    }

    /// Overrides exit and entry delays.
    pub fn with_delays(mut self, delays: DelayConfig) -> Self {
        self.delays = delays;
        self
    }

    /// Overrides the failed-PIN throttle.
    pub fn with_lockout(mut self, lockout: LockoutPolicy) -> Self {
        self.lockout = lockout;
        self
    }

    /// Adds a `switch@1` siren target.
    pub fn with_siren_target(mut self, path: impl Into<String>) -> Self {
        self.siren_targets.push(path.into());
        self
    }

    /// Adds a `notify.send.request@1` target.
    pub fn with_notify_target(mut self, path: impl Into<String>) -> Self {
        self.notify_targets.push(path.into());
        self
    }

    /// Enables or disables explicit force arming.
    pub fn with_force_arm_allowed(mut self, allowed: bool) -> Self {
        self.allow_force_arm = allowed;
        self
    }

    /// Enables or disables explicit bypass-on-arm.
    pub fn with_bypass_open_sensors_allowed(mut self, allowed: bool) -> Self {
        self.allow_bypass_open_sensors = allowed;
        self
    }

    /// Requires or drops the PIN requirement for arming.
    pub fn with_pin_to_arm(mut self, required: bool) -> Self {
        self.require_pin_to_arm = required;
        self
    }

    /// Requires or drops the PIN requirement for disarming, bypass and silence.
    pub fn with_pin_to_disarm(mut self, required: bool) -> Self {
        self.require_pin_to_disarm = required;
        self
    }

    /// Requires or drops the PIN requirement for panic.
    pub fn with_pin_to_panic(mut self, required: bool) -> Self {
        self.require_pin_to_panic = required;
        self
    }

    /// Overrides the tolerated clock skew, in seconds.
    pub fn with_max_clock_skew_secs(mut self, seconds: i64) -> Self {
        self.max_clock_skew_secs = seconds;
        self
    }

    /// Every watched sensor path, in declaration order.
    pub fn sensor_paths(&self) -> Vec<&str> {
        self.sensors
            .iter()
            .map(|sensor| sensor.path.as_str())
            .collect()
    }

    /// Validates the whole configuration, including cross-field rules.
    ///
    /// # Errors
    ///
    /// Returns the first violation found: an unusable adapter name or prefix, a panel or sensor
    /// path outside its allowed subtree, a duplicate path or slot, an over-large collection, an
    /// invalid sensor/user/delay/lockout field, a PIN requirement without any user, or an
    /// unsafe clock-skew window.
    pub fn validate(&self) -> AlarmResult<()> {
        validate_adapter_name(&self.adapter_name)?;
        let prefix = validate_owned_prefix(&self.owned_prefix)?;
        let panel = parse_path(&self.panel_path)?;
        if !panel.is_under(&prefix) || panel == prefix {
            return Err(AlarmError::OutsideOwnedPrefix {
                path: self.panel_path.clone(),
                prefix: prefix.as_str().to_owned(),
            });
        }

        if self.sensors.len() > MAX_SENSORS {
            return Err(AlarmError::TooMany {
                what: "sensors",
                actual: self.sensors.len(),
                max: MAX_SENSORS,
            });
        }
        if self.users.len() > MAX_USERS {
            return Err(AlarmError::TooMany {
                what: "users",
                actual: self.users.len(),
                max: MAX_USERS,
            });
        }
        if self.siren_targets.len() > MAX_TARGETS {
            return Err(AlarmError::TooMany {
                what: "siren targets",
                actual: self.siren_targets.len(),
                max: MAX_TARGETS,
            });
        }
        if self.notify_targets.len() > MAX_TARGETS {
            return Err(AlarmError::TooMany {
                what: "notify targets",
                actual: self.notify_targets.len(),
                max: MAX_TARGETS,
            });
        }

        let mut sensor_paths = BTreeSet::new();
        for sensor in &self.sensors {
            sensor.validate()?;
            if sensor.path == self.panel_path {
                return Err(AlarmError::Duplicate {
                    what: "path",
                    value: sensor.path.clone(),
                });
            }
            if !sensor_paths.insert(sensor.path.as_str()) {
                return Err(AlarmError::Duplicate {
                    what: "sensor path",
                    value: sensor.path.clone(),
                });
            }
        }

        let mut slots = BTreeSet::new();
        for user in &self.users {
            user.validate()?;
            if !slots.insert(user.slot) {
                return Err(AlarmError::Duplicate {
                    what: "user slot",
                    value: user.slot.to_string(),
                });
            }
        }

        self.delays.validate()?;
        self.lockout.validate()?;

        if (self.require_pin_to_arm || self.require_pin_to_disarm || self.require_pin_to_panic)
            && self.users.is_empty()
        {
            return Err(AlarmError::Config(
                "a PIN requirement needs at least one configured user slot".to_owned(),
            ));
        }

        let mut targets = BTreeSet::new();
        for target in self.siren_targets.iter().chain(self.notify_targets.iter()) {
            parse_path(target)?;
            if !targets.insert(target.as_str()) {
                return Err(AlarmError::Duplicate {
                    what: "target path",
                    value: target.clone(),
                });
            }
        }

        if !(1..=MAX_CLOCK_SKEW_SECS).contains(&self.max_clock_skew_secs) {
            return Err(AlarmError::OutOfRange {
                field: "max_clock_skew_secs",
                value: self.max_clock_skew_secs,
                min: 1,
                max: MAX_CLOCK_SKEW_SECS,
            });
        }

        Ok(())
    }
}

/// Validates an adapter name as a single path segment and a constructible adapter principal.
///
/// # Errors
///
/// Returns [`AlarmError::Config`] for an empty, padded, over-long, non-segment name or a name
/// that cannot form `/adapters/<name>`.
pub fn validate_adapter_name(name: &str) -> AlarmResult<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(AlarmError::Config(
            "adapter name must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_NAME_LEN {
        return Err(AlarmError::TooMany {
            what: "adapter name length",
            actual: trimmed.len(),
            max: MAX_NAME_LEN,
        });
    }
    if trimmed != name {
        return Err(AlarmError::Config(format!(
            "adapter name '{name}' must not start or end with whitespace"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AlarmError::Config(format!(
            "adapter name '{trimmed}' must be a single valid path segment"
        )));
    }
    PrincipalId::new(format!("/adapters/{name}")).map_err(|err| {
        AlarmError::Config(format!(
            "adapter name '{name}' is not a valid principal: {err}"
        ))
    })?;
    Ok(())
}

/// Validates `owned_prefix` as a non-root absolute Wrath path outside reserved subtrees.
///
/// # Errors
///
/// Returns [`AlarmError::InvalidPath`] for an unusable path, or [`AlarmError::Config`] for the
/// root and reserved `/system` or `/adapters` subtrees.
pub fn validate_owned_prefix(raw: &str) -> AlarmResult<Path> {
    let parsed = parse_path(raw)?;
    if parsed.as_str() == "/" {
        return Err(AlarmError::Config(
            "owned_prefix must not be the root path".to_owned(),
        ));
    }
    for reserved in RESERVED_PREFIXES {
        if parsed.is_under(&Path::new(reserved).expect("static reserved path is valid")) {
            return Err(AlarmError::Config(format!(
                "owned_prefix '{raw}' must not claim the reserved subtree '{reserved}'"
            )));
        }
    }
    Ok(parsed)
}

/// Parses and length-checks a configured path.
///
/// # Errors
///
/// Returns [`AlarmError::TooMany`] past [`MAX_PATH_LEN`] or [`AlarmError::InvalidPath`] when the
/// value is not an absolute Wrath path.
pub fn parse_path(raw: &str) -> AlarmResult<Path> {
    if raw.len() > MAX_PATH_LEN {
        return Err(AlarmError::TooMany {
            what: "path length",
            actual: raw.len(),
            max: MAX_PATH_LEN,
        });
    }
    Path::new(raw).map_err(|err| AlarmError::InvalidPath {
        path: raw.to_owned(),
        reason: err.to_string(),
    })
}

/// Validates a display name: non-empty, printable, padded-free and within [`MAX_NAME_LEN`].
///
/// # Errors
///
/// Returns [`AlarmError::InvalidName`] or [`AlarmError::TooMany`] for a rejected name.
pub fn validate_name(name: &str) -> AlarmResult<()> {
    if name.trim().is_empty() {
        return Err(AlarmError::InvalidName("name must not be empty".to_owned()));
    }
    if name.len() > MAX_NAME_LEN {
        return Err(AlarmError::TooMany {
            what: "name length",
            actual: name.len(),
            max: MAX_NAME_LEN,
        });
    }
    if name.trim() != name {
        return Err(AlarmError::InvalidName(
            "name must not start or end with whitespace".to_owned(),
        ));
    }
    if name.chars().any(char::is_control) {
        return Err(AlarmError::InvalidName(
            "name must not contain control characters".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pin::PinInput;

    const SALT: [u8; crate::pin::SALT_LEN] = [3u8; crate::pin::SALT_LEN];

    fn user(slot: u8, pin: &str) -> AlarmUserConfig {
        let pin = PinInput::new(pin).unwrap();
        let hash =
            PinHash::derive_with_rounds(&pin, slot, SALT, crate::pin::MIN_PIN_HASH_ROUNDS).unwrap();
        AlarmUserConfig::new(slot, "Resident", hash)
    }

    fn valid_config() -> AlarmConfig {
        AlarmConfig::new("/security")
            .with_sensor(AlarmSensorConfig::new(
                "/sensors/front_door",
                "Front Door",
                SensorKind::Contact,
                ZoneKind::Perimeter,
            ))
            .with_sensor(AlarmSensorConfig::new(
                "/sensors/hall_motion",
                "Hall Motion",
                SensorKind::Motion,
                ZoneKind::Interior,
            ))
            .with_sensor(AlarmSensorConfig::new(
                "/sensors/smoke",
                "Smoke",
                SensorKind::Smoke,
                ZoneKind::TwentyFourHourSafety,
            ))
            .with_user(user(1, "1234"))
    }

    #[test]
    fn a_reasonable_configuration_is_valid() {
        assert!(valid_config().validate().is_ok());
    }

    #[test]
    fn a_hazard_sensor_must_live_in_the_safety_zone() {
        let cfg = AlarmConfig::new("/security").with_sensor(AlarmSensorConfig::new(
            "/sensors/smoke",
            "Smoke",
            SensorKind::Smoke,
            ZoneKind::Perimeter,
        ));
        assert!(matches!(
            cfg.validate().unwrap_err(),
            AlarmError::InvalidZone { .. }
        ));
    }

    #[test]
    fn duplicate_sensor_paths_and_slots_are_refused() {
        let sensor = AlarmSensorConfig::new(
            "/sensors/front_door",
            "Front Door",
            SensorKind::Contact,
            ZoneKind::Perimeter,
        );
        let cfg = AlarmConfig::new("/security")
            .with_sensor(sensor.clone())
            .with_sensor(sensor);
        assert!(matches!(
            cfg.validate().unwrap_err(),
            AlarmError::Duplicate { .. }
        ));

        let cfg = AlarmConfig::new("/security")
            .with_user(user(1, "1234"))
            .with_user(user(1, "5678"));
        assert!(matches!(
            cfg.validate().unwrap_err(),
            AlarmError::Duplicate { .. }
        ));
    }

    #[test]
    fn the_panel_must_live_under_owned_prefix() {
        let cfg = AlarmConfig::new("/security").with_panel_path("/elsewhere/panel");
        assert!(matches!(
            cfg.validate().unwrap_err(),
            AlarmError::OutsideOwnedPrefix { .. }
        ));
        let cfg = AlarmConfig::new("/security").with_panel_path("/security");
        assert!(matches!(
            cfg.validate().unwrap_err(),
            AlarmError::OutsideOwnedPrefix { .. }
        ));
    }

    #[test]
    fn pin_requirements_need_a_user_slot() {
        for cfg in [
            AlarmConfig::new("/security").with_pin_to_arm(true),
            AlarmConfig::new("/security").with_pin_to_disarm(true),
            AlarmConfig::new("/security").with_pin_to_panic(true),
        ] {
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn delays_lockout_and_clock_skew_are_bounded() {
        assert!(AlarmConfig::new("/security")
            .with_delays(DelayConfig::new(MAX_EXIT_DELAY_SECS + 1, 0))
            .validate()
            .is_err());
        assert!(AlarmConfig::new("/security")
            .with_delays(DelayConfig::new(0, MAX_ENTRY_DELAY_SECS + 1))
            .validate()
            .is_err());
        assert!(AlarmConfig::new("/security")
            .with_lockout(LockoutPolicy::new(0, 300))
            .validate()
            .is_err());
        assert!(AlarmConfig::new("/security")
            .with_lockout(LockoutPolicy::new(5, MAX_LOCKOUT_SECS + 1))
            .validate()
            .is_err());
        assert!(AlarmConfig::new("/security")
            .with_max_clock_skew_secs(0)
            .validate()
            .is_err());
        assert!(AlarmConfig::new("/security")
            .with_max_clock_skew_secs(MAX_CLOCK_SKEW_SECS + 1)
            .validate()
            .is_err());
    }

    #[test]
    fn target_paths_are_validated_and_unique() {
        let cfg = AlarmConfig::new("/security")
            .with_siren_target("/actuators/siren")
            .with_notify_target("/notify/push");
        assert!(cfg.validate().is_ok());
        let cfg = AlarmConfig::new("/security")
            .with_siren_target("/actuators/siren")
            .with_notify_target("/actuators/siren");
        assert!(matches!(
            cfg.validate().unwrap_err(),
            AlarmError::Duplicate { .. }
        ));
        let cfg = AlarmConfig::new("/security").with_siren_target("siren");
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn reserved_prefixes_and_bad_names_are_rejected() {
        assert!(validate_owned_prefix("/").is_err());
        assert!(validate_owned_prefix("/system/alarm").is_err());
        assert!(validate_owned_prefix("/adapters/alarm").is_err());
        assert!(validate_owned_prefix("/security").is_ok());
        assert!(validate_adapter_name("has/slash").is_err());
        assert!(validate_adapter_name(" spaced ").is_err());
        assert!(validate_adapter_name("alarm").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name(" padded ").is_err());
        assert!(validate_name("Front Door").is_ok());
    }

    #[test]
    fn a_user_debug_never_prints_the_stored_pin_material() {
        let rendered = format!("{:?}", user(1, "1234"));
        assert!(rendered.contains("REDACTED"));
        assert!(!rendered.contains("1234"));
    }
}
