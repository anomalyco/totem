//! Geofence configuration, great-circle distance and zone matching.

use thiserror::Error;

use crate::schemas::is_valid_zone_token;

/// Mean Earth radius in metres.
const EARTH_RADIUS_M: f64 = 6_371_000.0;

/// Maximum number of configured zones the fusion engine will accept.
pub const MAX_ZONES: usize = 32;

/// Upper bound applied to reported GPS accuracy when inflating a geofence margin.
const MAX_ACCURACY_MARGIN_M: f64 = 100.0;

/// One circular geofence.
#[derive(Debug, Clone, PartialEq)]
pub struct ZoneConfig {
    /// Zone name: `"home"` for the home geofence or a named zone such as `"work"`.
    pub name: String,
    /// Latitude in degrees.
    pub lat: f64,
    /// Longitude in degrees.
    pub lon: f64,
    /// Radius in metres; must be strictly positive.
    pub radius_m: f64,
}

/// Invalid [`ZoneConfig`] value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ZoneError {
    #[error("zone name must be 1..=32 characters of [a-z0-9_-]")]
    InvalidName,
    #[error("zone latitude must be finite and within [-90, 90]")]
    InvalidLatitude,
    #[error("zone longitude must be finite and within [-180, 180]")]
    InvalidLongitude,
    #[error("zone radius must be finite and > 0 metres")]
    InvalidRadius,
}

impl ZoneConfig {
    /// Creates a zone and validates it immediately.
    pub fn new(
        name: impl Into<String>,
        lat: f64,
        lon: f64,
        radius_m: f64,
    ) -> Result<Self, ZoneError> {
        let zone = Self {
            name: name.into(),
            lat,
            lon,
            radius_m,
        };
        zone.validate()?;
        Ok(zone)
    }

    /// Validates name, coordinates and radius.
    pub fn validate(&self) -> Result<(), ZoneError> {
        if !is_valid_zone_token(&self.name) {
            return Err(ZoneError::InvalidName);
        }
        if !self.lat.is_finite() || !(-90.0..=90.0).contains(&self.lat) {
            return Err(ZoneError::InvalidLatitude);
        }
        if !self.lon.is_finite() || !(-180.0..=180.0).contains(&self.lon) {
            return Err(ZoneError::InvalidLongitude);
        }
        if !self.radius_m.is_finite() || self.radius_m <= 0.0 {
            return Err(ZoneError::InvalidRadius);
        }
        Ok(())
    }
}

/// Great-circle distance between two coordinates in metres (haversine formula).
pub fn haversine_distance_m(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let phi1 = lat1.to_radians();
    let phi2 = lat2.to_radians();
    let delta_phi = (lat2 - lat1).to_radians();
    let delta_lambda = (lon2 - lon1).to_radians();

    let sin_phi = (delta_phi / 2.0).sin();
    let sin_lambda = (delta_lambda / 2.0).sin();
    let a = sin_phi * sin_phi + phi1.cos() * phi2.cos() * sin_lambda * sin_lambda;
    let c = 2.0 * a.clamp(0.0, 1.0).sqrt().asin();
    EARTH_RADIUS_M * c
}

/// Finds the best matching zone for a GPS fix.
///
/// A zone matches when `distance <= radius + accuracy_margin`, where the margin is
/// half of the reported accuracy clamped to `0..=100` metres. Among matches the
/// smallest normalized distance (`distance / reach`) wins, but a matching `"home"`
/// zone is preferred whenever it is within a small margin of the best candidate so
/// indoor accuracy noise never bounces a person out of their own home.
pub fn match_zone(
    zones: &[ZoneConfig],
    lat: f64,
    lon: f64,
    accuracy_m: f64,
) -> Option<(&ZoneConfig, f64)> {
    if !lat.is_finite() || !lon.is_finite() {
        return None;
    }
    let accuracy = if accuracy_m.is_finite() {
        accuracy_m.clamp(0.0, MAX_ACCURACY_MARGIN_M)
    } else {
        MAX_ACCURACY_MARGIN_M
    };
    let margin = accuracy * 0.5;

    let mut best: Option<(&ZoneConfig, f64, f64)> = None;
    let mut best_home: Option<(&ZoneConfig, f64, f64)> = None;

    for zone in zones {
        if zone.validate().is_err() {
            continue;
        }
        let distance = haversine_distance_m(lat, lon, zone.lat, zone.lon);
        if !distance.is_finite() {
            continue;
        }
        let reach = zone.radius_m + margin;
        if distance > reach {
            continue;
        }
        let normalized = distance / reach.max(1.0);
        let candidate = (zone, distance, normalized);
        if zone.name == "home" {
            if best_home.is_none_or(|current| normalized < current.2) {
                best_home = Some(candidate);
            }
        } else if best.is_none_or(|current| normalized < current.2) {
            best = Some(candidate);
        }
    }

    if let Some(home) = best_home {
        if best.is_none_or(|other| home.2 <= other.2 + 0.10) {
            return Some((home.0, home.1));
        }
    }
    best.map(|(zone, distance, _)| (zone, distance))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> Vec<ZoneConfig> {
        vec![
            ZoneConfig::new("home", 37.7749, -122.4194, 120.0).expect("valid zone"),
            ZoneConfig::new("work", 37.8049, -122.4194, 150.0).expect("valid zone"),
            ZoneConfig::new("gym", 37.7649, -122.4094, 90.0).expect("valid zone"),
        ]
    }

    #[test]
    fn rejects_invalid_zone_configs() {
        assert_eq!(
            ZoneConfig::new("Home", 0.0, 0.0, 10.0),
            Err(ZoneError::InvalidName)
        );
        assert_eq!(
            ZoneConfig::new("home", f64::NAN, 0.0, 10.0),
            Err(ZoneError::InvalidLatitude)
        );
        assert_eq!(
            ZoneConfig::new("home", 0.0, 181.0, 10.0),
            Err(ZoneError::InvalidLongitude)
        );
        assert_eq!(
            ZoneConfig::new("home", 0.0, 0.0, 0.0),
            Err(ZoneError::InvalidRadius)
        );
    }

    #[test]
    fn haversine_matches_known_distance() {
        let distance = haversine_distance_m(52.2297, 21.0122, 52.2297, 21.0122);
        assert!(distance < 0.001);
        let one_degree = haversine_distance_m(0.0, 0.0, 0.0, 1.0);
        assert!((one_degree - 111_194.9).abs() < 500.0);
    }

    #[test]
    fn matches_home_work_and_outside() {
        let zones = home();
        let at_home = match_zone(&zones, 37.7749, -122.4194, 15.0).expect("home matches");
        assert_eq!(at_home.0.name, "home");

        let at_work = match_zone(&zones, 37.8049, -122.4194, 15.0).expect("work matches");
        assert_eq!(at_work.0.name, "work");

        assert!(match_zone(&zones, 37.9000, -122.3000, 5.0).is_none());
    }

    #[test]
    fn home_is_preferred_when_zones_overlap() {
        let zones = vec![
            ZoneConfig::new("home", 0.0, 0.0, 200.0).expect("valid zone"),
            ZoneConfig::new("work", 0.0, 0.0016, 200.0).expect("valid zone"),
        ];
        let matched = match_zone(&zones, 0.0, 0.0008, 10.0).expect("a zone matches");
        assert_eq!(matched.0.name, "home");
    }
}
