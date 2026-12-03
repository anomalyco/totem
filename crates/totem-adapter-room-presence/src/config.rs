//! Configuration values and their validation for the room-presence Adapter.
//!
//! These types are plain values: constructing one performs no I/O, and [`RoomPresenceConfig::validate`]
//! is a pure check over the fields. The Adapter shell and the pure core share the same types, so
//! a configuration that the shell accepts is exactly the configuration the core was proven
//! against.
//!
//! # What a deployment describes
//!
//! - **Scanners.** Each BLE scanner that can hear the tracked devices has a stable source
//!   identifier (the `source` or `scanner` field of a `ble.advertisement@1` Fact), a room, its
//!   reference transmit power, its path-loss exponent and an optional calibration offset. A room
//!   may contain several scanners; their readings are combined by taking the closest one.
//! - **Devices.** Each tracked device has a slug used in Totem paths and one or both identity
//!   keys: a public Bluetooth address, or an opaque IRK tag that an upstream resolver attaches
//!   to a rotating private address. This Adapter never resolves an IRK itself and never sees a
//!   key: it only matches the opaque tag it is given.
//!
//! Every identifier is validated before it can reach a path, a schema payload or a log line.

use std::collections::BTreeSet;

use thiserror::Error;

use crate::math::{Point, RssiSmoothing};

/// Maximum number of configured scanners.
pub const MAX_SCANNERS: usize = 32;
/// Maximum number of rooms across the configured scanners.
pub const MAX_ROOMS: usize = 32;
/// Maximum number of tracked devices.
pub const MAX_DEVICES: usize = 64;
/// Maximum length of a room or device slug.
pub const MAX_SLUG_CHARS: usize = 32;
/// Maximum length of a scanner source identifier or device tag.
pub const MAX_SOURCE_ID_CHARS: usize = 64;

/// One configured BLE scanner and the room it covers.
#[derive(Debug, Clone, PartialEq)]
pub struct ScannerConfig {
    /// Stable source identifier: the `scanner` or `source` field a `ble.advertisement@1` Fact
    /// carries, compared case-insensitively.
    pub id: String,
    /// Room slug this scanner covers, `[a-z0-9_-]{1,32}`.
    pub room: String,
    /// Reference RSSI in dBm at one metre. A scanner that reports weaker signals than the
    /// reference uses a value closer to its own one-metre reading.
    pub tx_power_dbm: f64,
    /// Path-loss exponent for this scanner's environment, usually `1.8` to `4.0` indoors.
    pub path_loss_exponent: f64,
    /// Offset in dB added to [`Self::tx_power_dbm`] to correct a scanner-specific bias.
    pub calibration_offset_db: f64,
    /// Optional position on the deployment's local indoor plane, used for multilateration.
    pub position_m: Option<Point>,
}

impl ScannerConfig {
    /// Builds a scanner with the default one-metre reference of `-59 dBm`, exponent `2.0` and no
    /// calibration offset.
    pub fn new(id: impl Into<String>, room: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            room: room.into(),
            tx_power_dbm: -59.0,
            path_loss_exponent: 2.0,
            calibration_offset_db: 0.0,
            position_m: None,
        }
    }

    /// Sets the reference RSSI at one metre.
    pub fn with_tx_power_dbm(mut self, tx_power_dbm: f64) -> Self {
        self.tx_power_dbm = tx_power_dbm;
        self
    }

    /// Sets the path-loss exponent.
    pub fn with_path_loss_exponent(mut self, path_loss_exponent: f64) -> Self {
        self.path_loss_exponent = path_loss_exponent;
        self
    }

    /// Sets the calibration offset in dB.
    pub fn with_calibration_offset_db(mut self, calibration_offset_db: f64) -> Self {
        self.calibration_offset_db = calibration_offset_db;
        self
    }

    /// Places the scanner on the deployment's local indoor plane.
    pub fn with_position_m(mut self, x_m: f64, y_m: f64) -> Self {
        self.position_m = Some(Point::new(x_m, y_m));
        self
    }
}

/// One device this Adapter tracks.
///
/// At least one identity key must be present. Both may be present at once: a source that resolves
/// a rotating address to an IRK tag can still also report the address, and either match locates
/// the same device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedDevice {
    /// Slug used in this Adapter's paths and payloads, `[a-z0-9_-]{1,32}`.
    pub id: String,
    /// Public Bluetooth address, in any `AA:BB:CC:DD:EE:FF`, `AA-BB-...` or bare-hex spelling.
    pub address: Option<String>,
    /// Opaque tag an upstream source uses for a device whose address rotates.
    pub irk_tag: Option<String>,
}

impl TrackedDevice {
    /// Builds a tracked device with no identity key; add one with [`Self::with_address`] or
    /// [`Self::with_irk_tag`] before validating the configuration.
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            address: None,
            irk_tag: None,
        }
    }

    /// Tracks the device by its public Bluetooth address.
    pub fn with_address(mut self, address: impl Into<String>) -> Self {
        self.address = Some(address.into());
        self
    }

    /// Tracks the device by an opaque upstream IRK tag.
    pub fn with_irk_tag(mut self, irk_tag: impl Into<String>) -> Self {
        self.irk_tag = Some(irk_tag.into());
        self
    }
}

/// The complete pure configuration of the room-presence core.
#[derive(Debug, Clone, PartialEq)]
pub struct RoomPresenceConfig {
    /// Scanners that contribute readings.
    pub scanners: Vec<ScannerConfig>,
    /// Devices that may be located.
    pub devices: Vec<TrackedDevice>,
    /// Smoothing applied to each scanner's readings for each device.
    pub smoothing: RssiSmoothing,
    /// A scanner reading older than this many seconds stops counting toward a fix.
    pub stale_after_secs: u64,
    /// How long a challenger room must stay ahead before it becomes the assigned room.
    pub dwell_secs: u64,
    /// How much closer a challenger must be, in metres, to start a room change.
    pub distance_margin_m: f64,
    /// Distances are clamped to this many metres.
    pub max_distance_m: f64,
}

impl Default for RoomPresenceConfig {
    fn default() -> Self {
        Self {
            scanners: Vec::new(),
            devices: Vec::new(),
            smoothing: RssiSmoothing::default(),
            stale_after_secs: 30,
            dwell_secs: 5,
            distance_margin_m: 0.8,
            max_distance_m: 100.0,
        }
    }
}

impl RoomPresenceConfig {
    /// Validates every scanner, room, device, identity key and tuning parameter.
    ///
    /// # Errors
    ///
    /// The first [`RoomPresenceConfigError`] found. Validation is ordered so the message is
    /// stable for a given configuration.
    pub fn validate(&self) -> Result<(), RoomPresenceConfigError> {
        if self.scanners.is_empty() {
            return Err(RoomPresenceConfigError::NoScanners);
        }
        if self.scanners.len() > MAX_SCANNERS {
            return Err(RoomPresenceConfigError::TooManyScanners);
        }
        if self.devices.is_empty() {
            return Err(RoomPresenceConfigError::NoDevices);
        }
        if self.devices.len() > MAX_DEVICES {
            return Err(RoomPresenceConfigError::TooManyDevices);
        }

        let mut scanner_ids = BTreeSet::new();
        let mut rooms = BTreeSet::new();
        for scanner in &self.scanners {
            if !is_valid_source_id(&scanner.id) {
                return Err(RoomPresenceConfigError::InvalidScannerId);
            }
            if !scanner_ids.insert(scanner.id.trim().to_ascii_lowercase()) {
                return Err(RoomPresenceConfigError::DuplicateScannerId);
            }
            if !is_valid_slug(&scanner.room) {
                return Err(RoomPresenceConfigError::InvalidRoom);
            }
            rooms.insert(scanner.room.clone());
            if !scanner.tx_power_dbm.is_finite() || !(-100.0..=20.0).contains(&scanner.tx_power_dbm)
            {
                return Err(RoomPresenceConfigError::InvalidTxPower);
            }
            if !scanner.path_loss_exponent.is_finite()
                || !(1.0..=8.0).contains(&scanner.path_loss_exponent)
            {
                return Err(RoomPresenceConfigError::InvalidPathLossExponent);
            }
            if !scanner.calibration_offset_db.is_finite()
                || !(-30.0..=30.0).contains(&scanner.calibration_offset_db)
            {
                return Err(RoomPresenceConfigError::InvalidCalibrationOffset);
            }
            if let Some(point) = scanner.position_m {
                if !point.is_finite()
                    || !(-10_000.0..=10_000.0).contains(&point.x_m)
                    || !(-10_000.0..=10_000.0).contains(&point.y_m)
                {
                    return Err(RoomPresenceConfigError::InvalidScannerPosition);
                }
            }
        }
        if rooms.len() > MAX_ROOMS {
            return Err(RoomPresenceConfigError::TooManyRooms);
        }

        let mut device_ids = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        let mut tags = BTreeSet::new();
        for device in &self.devices {
            if !is_valid_slug(&device.id) {
                return Err(RoomPresenceConfigError::InvalidDeviceId);
            }
            if !device_ids.insert(device.id.clone()) {
                return Err(RoomPresenceConfigError::DuplicateDeviceId);
            }
            if device.address.is_none() && device.irk_tag.is_none() {
                return Err(RoomPresenceConfigError::MissingDeviceIdentity);
            }
            if let Some(address) = device.address.as_deref() {
                let Some(normalized) = normalize_address(address) else {
                    return Err(RoomPresenceConfigError::InvalidDeviceAddress);
                };
                if !addresses.insert(normalized) {
                    return Err(RoomPresenceConfigError::DuplicateDeviceAddress);
                }
            }
            if let Some(tag) = device.irk_tag.as_deref() {
                let normalized = tag.trim().to_ascii_lowercase();
                if !is_valid_source_id(normalized.as_str()) {
                    return Err(RoomPresenceConfigError::InvalidDeviceTag);
                }
                if !tags.insert(normalized) {
                    return Err(RoomPresenceConfigError::DuplicateDeviceTag);
                }
            }
        }

        if !self.smoothing.is_valid() {
            return Err(RoomPresenceConfigError::InvalidSmoothing);
        }
        if !(1..=3_600).contains(&self.stale_after_secs) {
            return Err(RoomPresenceConfigError::InvalidStaleAfter);
        }
        if self.dwell_secs > 600 {
            return Err(RoomPresenceConfigError::InvalidDwell);
        }
        if !self.distance_margin_m.is_finite() || !(0.0..=50.0).contains(&self.distance_margin_m) {
            return Err(RoomPresenceConfigError::InvalidDistanceMargin);
        }
        if !self.max_distance_m.is_finite() || !(1.0..=1_000.0).contains(&self.max_distance_m) {
            return Err(RoomPresenceConfigError::InvalidMaxDistance);
        }
        Ok(())
    }

    /// Returns every configured room slug once, in sorted order.
    pub fn rooms(&self) -> Vec<String> {
        self.scanners
            .iter()
            .map(|scanner| scanner.room.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

/// A configuration problem, reported before any Device or fact exists.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RoomPresenceConfigError {
    /// No scanner was configured.
    #[error("at least one scanner is required")]
    NoScanners,
    /// More scanners than the bounded table holds.
    #[error("at most 32 scanners are supported")]
    TooManyScanners,
    /// More rooms than the bounded table holds.
    #[error("at most 32 rooms are supported")]
    TooManyRooms,
    /// No device was configured.
    #[error("at least one tracked device is required")]
    NoDevices,
    /// More devices than the bounded table holds.
    #[error("at most 64 tracked devices are supported")]
    TooManyDevices,
    /// A scanner identifier is empty, too long or contains an illegal character.
    #[error("scanner ids must be 1..=64 characters of letters, digits, '_', '-', '.' or ':'")]
    InvalidScannerId,
    /// Two scanners share a case-insensitive identifier.
    #[error("scanner ids must be unique")]
    DuplicateScannerId,
    /// A room slug is not `[a-z0-9_-]{1,32}`.
    #[error("room slugs must match [a-z0-9_-]{{1,32}}")]
    InvalidRoom,
    /// The one-metre reference power is outside its legal range.
    #[error("tx_power_dbm must be finite and within [-100, 20]")]
    InvalidTxPower,
    /// The path-loss exponent is outside its legal range.
    #[error("path_loss_exponent must be finite and within [1, 8]")]
    InvalidPathLossExponent,
    /// The calibration offset is outside its legal range.
    #[error("calibration_offset_db must be finite and within [-30, 30]")]
    InvalidCalibrationOffset,
    /// A scanner position is non-finite or implausibly far from the deployment origin.
    #[error("scanner positions must be finite and within [-10000, 10000] metres")]
    InvalidScannerPosition,
    /// A device slug is not `[a-z0-9_-]{1,32}`.
    #[error("device ids must match [a-z0-9_-]{{1,32}}")]
    InvalidDeviceId,
    /// Two devices share a slug.
    #[error("device ids must be unique")]
    DuplicateDeviceId,
    /// A tracked device has neither an address nor an IRK tag.
    #[error("a tracked device needs an address or an irk_tag")]
    MissingDeviceIdentity,
    /// An address is not twelve hexadecimal digits, optionally separated by `:` or `-`.
    #[error("device addresses must be twelve hexadecimal digits")]
    InvalidDeviceAddress,
    /// Two devices share a normalized address.
    #[error("device addresses must be unique")]
    DuplicateDeviceAddress,
    /// An IRK tag is empty, too long or contains an illegal character.
    #[error("device tags must be 1..=64 characters of letters, digits, '_', '-', '.' or ':'")]
    InvalidDeviceTag,
    /// Two devices share a case-insensitive IRK tag.
    #[error("device tags must be unique")]
    DuplicateDeviceTag,
    /// A smoothing parameter is non-finite or outside its legal range.
    #[error("smoothing parameters must be finite and positive (EWMA alpha in (0, 1])")]
    InvalidSmoothing,
    /// Stale expiry is outside its legal range.
    #[error("stale_after_secs must be within [1, 3600]")]
    InvalidStaleAfter,
    /// Dwell is outside its legal range.
    #[error("dwell_secs must be at most 600")]
    InvalidDwell,
    /// The distance margin is outside its legal range.
    #[error("distance_margin_m must be finite and within [0, 50]")]
    InvalidDistanceMargin,
    /// The maximum distance is outside its legal range.
    #[error("max_distance_m must be finite and within [1, 1000]")]
    InvalidMaxDistance,
}

impl RssiSmoothing {
    /// Returns `true` when this smoothing configuration can be used.
    pub fn is_valid(self) -> bool {
        match self {
            Self::Ewma { alpha } => alpha.is_finite() && alpha > 0.0 && alpha <= 1.0,
            Self::Kalman {
                process_noise,
                measurement_noise,
                initial_variance,
            } => {
                process_noise.is_finite()
                    && process_noise > 0.0
                    && measurement_noise.is_finite()
                    && measurement_noise > 0.0
                    && initial_variance.is_finite()
                    && initial_variance > 0.0
            }
        }
    }
}

/// Returns `true` for a lowercase room or device slug, `[a-z0-9_-]{1,32}`.
pub fn is_valid_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SLUG_CHARS
        && value
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'))
}

/// Returns `true` for a scanner identifier or opaque tag.
///
/// Case is not significant: a configured identifier is normalized to lowercase before matching,
/// and an incoming `source` is normalized the same way.
pub fn is_valid_source_id(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_SOURCE_ID_CHARS
        && trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':'))
}

/// Normalizes a Bluetooth address to twelve lowercase hexadecimal digits.
///
/// Accepts `AA:BB:CC:DD:EE:FF`, `AA-BB-CC-DD-EE-FF` and the bare twelve-digit form. Returns
/// `None` for any other length or character.
pub fn normalize_address(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() > 32 {
        return None;
    }
    let mut digits = String::with_capacity(12);
    for ch in trimmed.chars() {
        if matches!(ch, ':' | '-') {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return None;
        }
        digits.push(ch.to_ascii_lowercase());
    }
    if digits.len() == 12 {
        Some(digits)
    } else {
        None
    }
}
