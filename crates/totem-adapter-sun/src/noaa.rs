//! Clean-room pure-Rust NOAA solar position and sunrise/sunset calculator.
//!
//! Implements the public NOAA Global Monitoring Laboratory solar equations
//! (derived from Jean Meeus, *Astronomical Algorithms*):
//! <https://gml.noaa.gov/grad/solcalc/calcdetails.html>
//!
//! Zero network access, zero floating-point panics (polar day and polar night
//! return `None` for missing risings/settings).

use chrono::{DateTime, Duration, NaiveDate, Timelike, Utc};
use serde::{Deserialize, Serialize};
use totem_adapter_sdk::pure::AlgebraError;
use totem_adapter_sdk::SunPosition;

/// Standard solar zenith angle at sunrise/sunset (90°50' = 90.833°),
/// accounting for solar semi-diameter (0.266°) and atmospheric refraction (0.567°).
const SUNRISE_SUNSET_ZENITH_DEG: f64 = 90.833;

/// Validated geographic coordinates in decimal degrees (WGS-84).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SolarCoordinates {
    /// Latitude in decimal degrees (`-90.0..=90.0`, positive North).
    pub latitude_deg: f64,
    /// Longitude in decimal degrees (`-180.0..=180.0`, positive East).
    pub longitude_deg: f64,
}

impl SolarCoordinates {
    /// Constructs validated geographic coordinates.
    pub fn new(latitude_deg: f64, longitude_deg: f64) -> Result<Self, AlgebraError> {
        if !latitude_deg.is_finite() || !(-90.0..=90.0).contains(&latitude_deg) {
            return Err(AlgebraError::Decode {
                message: format!(
                    "latitude_deg must be finite and within [-90, 90], got {latitude_deg}"
                ),
            });
        }
        if !longitude_deg.is_finite() || !(-180.0..=180.0).contains(&longitude_deg) {
            return Err(AlgebraError::Decode {
                message: format!(
                    "longitude_deg must be finite and within [-180, 180], got {longitude_deg}"
                ),
            });
        }
        Ok(Self {
            latitude_deg,
            longitude_deg,
        })
    }
}

/// Converts a UTC timestamp into its astronomical Julian Day number.
pub fn julian_day(at: DateTime<Utc>) -> f64 {
    let secs = at.timestamp() as f64 + f64::from(at.timestamp_subsec_nanos()) / 1_000_000_000.0;
    secs / 86_400.0 + 2_440_587.5
}

/// Converts a Julian Day number into Julian Centuries since J2000.0.
fn julian_century(jd: f64) -> f64 {
    (jd - 2_451_545.0) / 36_525.0
}

#[derive(Debug, Clone, Copy)]
struct SolarEphemeris {
    declination_rad: f64,
    eq_time_min: f64,
}

/// Computes solar declination (radians) and equation of time (minutes) for Julian Century `t`.
fn solar_ephemeris(t: f64) -> SolarEphemeris {
    let l0_deg = (280.46646 + t * (36000.76983 + t * 0.0003032)).rem_euclid(360.0);
    let m_deg = 357.52911 + t * (35999.05029 - 0.0001537 * t);
    let e = 0.016708634 - t * (0.000042037 + 0.0000001267 * t);

    let m_rad = m_deg.to_radians();
    let eq_center_deg = m_rad.sin() * (1.914602 - t * (0.004817 + 0.000014 * t))
        + (2.0 * m_rad).sin() * (0.019993 - 0.000101 * t)
        + (3.0 * m_rad).sin() * 0.000289;

    let true_lon_deg = l0_deg + eq_center_deg;
    let omega_rad = (125.04 - 1934.136 * t).to_radians();
    let app_lon_rad = (true_lon_deg - 0.00569 - 0.00478 * omega_rad.sin()).to_radians();

    let mean_obliq_deg =
        23.0 + (26.0 + (21.448 - t * (46.815 + t * (0.00059 - t * 0.001813))) / 60.0) / 60.0;
    let corr_obliq_rad = (mean_obliq_deg + 0.00256 * omega_rad.cos()).to_radians();

    let declination_rad = (corr_obliq_rad.sin() * app_lon_rad.sin())
        .clamp(-1.0, 1.0)
        .asin();

    let y = (corr_obliq_rad / 2.0).tan().powi(2);
    let l0_rad = l0_deg.to_radians();
    let eq_time_rad = y * (2.0 * l0_rad).sin() - 2.0 * e * m_rad.sin()
        + 4.0 * e * y * m_rad.sin() * (2.0 * l0_rad).cos()
        - 0.5 * y * y * (4.0 * l0_rad).sin()
        - 1.25 * e * e * (2.0 * m_rad).sin();
    let eq_time_min = 4.0 * eq_time_rad.to_degrees();

    SolarEphemeris {
        declination_rad,
        eq_time_min,
    }
}

/// Computes approximate atmospheric refraction correction in degrees for raw solar elevation.
fn atmospheric_refraction_deg(raw_elevation_deg: f64) -> f64 {
    if raw_elevation_deg > 85.0 {
        0.0
    } else if raw_elevation_deg > 5.0 {
        let te = raw_elevation_deg.to_radians().tan();
        (58.1 / te - 0.07 / te.powi(3) + 0.000086 / te.powi(5)) / 3600.0
    } else if raw_elevation_deg > -0.575 {
        let e = raw_elevation_deg;
        (1735.0 + e * (-518.2 + e * (103.4 + e * (-12.79 + e * 0.711)))) / 3600.0
    } else {
        let te = raw_elevation_deg.to_radians().tan();
        if te.abs() < 1e-9 {
            0.0
        } else {
            (-20.772 / te) / 3600.0
        }
    }
}

/// Computes sunrise and sunset UTC timestamps for a given UTC calendar date, if both occur.
///
/// Uses a two-pass NOAA refinement so ephemeris drift across the day is accounted for.
/// Returns `(None, None)` during polar day (midnight sun) or polar night.
pub fn sunrise_sunset_for_date(
    coords: SolarCoordinates,
    date: NaiveDate,
) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
    let midnight = match date.and_hms_opt(0, 0, 0) {
        Some(ndt) => ndt.and_utc(),
        None => return (None, None),
    };

    let rising = refine_horizon_crossing(coords, midnight, true);
    let setting = refine_horizon_crossing(coords, midnight, false);
    (rising, setting)
}

fn refine_horizon_crossing(
    coords: SolarCoordinates,
    midnight: DateTime<Utc>,
    is_sunrise: bool,
) -> Option<DateTime<Utc>> {
    // Initial estimate at solar noon (12:00 UTC minus longitude time offset).
    let mut est_min = 720.0 - 4.0 * coords.longitude_deg;
    for _ in 0..2 {
        let est_ms = (est_min * 60_000.0).round();
        if !est_ms.is_finite() {
            return None;
        }
        let est_dt = midnight.checked_add_signed(Duration::milliseconds(est_ms as i64))?;
        let eph = solar_ephemeris(julian_century(julian_day(est_dt)));
        let ha_deg = sunrise_hour_angle_deg(coords.latitude_deg, eph.declination_rad)?;
        let noon_min = 720.0 - 4.0 * coords.longitude_deg - eph.eq_time_min;
        est_min = if is_sunrise {
            noon_min - 4.0 * ha_deg
        } else {
            noon_min + 4.0 * ha_deg
        };
    }
    let final_ms = (est_min * 60_000.0).round();
    if !final_ms.is_finite() {
        return None;
    }
    midnight.checked_add_signed(Duration::milliseconds(final_ms as i64))
}

fn sunrise_hour_angle_deg(latitude_deg: f64, declination_rad: f64) -> Option<f64> {
    let lat_rad = latitude_deg.to_radians();
    let cos_lat = lat_rad.cos();
    let cos_decl = declination_rad.cos();
    if cos_lat.abs() < 1e-12 || cos_decl.abs() < 1e-12 {
        return None;
    }
    let cos_ha = SUNRISE_SUNSET_ZENITH_DEG.to_radians().cos() / (cos_lat * cos_decl)
        - lat_rad.tan() * declination_rad.tan();
    if !(-1.0..=1.0).contains(&cos_ha) {
        return None;
    }
    Some(cos_ha.acos().to_degrees())
}

/// Computes the complete NOAA [`SunPosition`] (`sun@1`) for `coords` at UTC instant `at`.
pub fn compute_solar_position(coords: SolarCoordinates, at: DateTime<Utc>) -> SunPosition {
    let jd = julian_day(at);
    let t = julian_century(jd);
    let eph = solar_ephemeris(t);

    let utc_minutes = f64::from(at.hour()) * 60.0
        + f64::from(at.minute())
        + (f64::from(at.second()) + f64::from(at.nanosecond()) / 1_000_000_000.0) / 60.0;
    let true_solar_time =
        (utc_minutes + eph.eq_time_min + 4.0 * coords.longitude_deg).rem_euclid(1440.0);

    let hour_angle_deg = if true_solar_time / 4.0 < 0.0 {
        true_solar_time / 4.0 + 180.0
    } else {
        true_solar_time / 4.0 - 180.0
    };
    let hour_angle_rad = hour_angle_deg.to_radians();

    let lat_rad = coords.latitude_deg.to_radians();
    let cos_zenith = (lat_rad.sin() * eph.declination_rad.sin()
        + lat_rad.cos() * eph.declination_rad.cos() * hour_angle_rad.cos())
    .clamp(-1.0, 1.0);
    let zenith_rad = cos_zenith.acos();
    let zenith_deg = zenith_rad.to_degrees();
    let raw_elevation = 90.0 - zenith_deg;
    let elevation = raw_elevation + atmospheric_refraction_deg(raw_elevation);

    let denom = lat_rad.cos() * zenith_rad.sin();
    let azimuth = if denom.abs() < 1e-12 {
        if coords.latitude_deg >= eph.declination_rad.to_degrees() {
            180.0
        } else {
            0.0
        }
    } else {
        let cos_az =
            ((lat_rad.sin() * cos_zenith - eph.declination_rad.sin()) / denom).clamp(-1.0, 1.0);
        let az_deg = cos_az.acos().to_degrees();
        if hour_angle_deg > 0.0 {
            (az_deg + 180.0).rem_euclid(360.0)
        } else {
            (540.0 - az_deg).rem_euclid(360.0)
        }
    };

    let base_date = at.date_naive();
    let mut next_rising: Option<DateTime<Utc>> = None;
    let mut next_setting: Option<DateTime<Utc>> = None;
    for day_offset in -1..=2 {
        if let Some(day) = base_date.checked_add_signed(Duration::days(day_offset)) {
            let (sr, ss) = sunrise_sunset_for_date(coords, day);
            if let Some(r) = sr {
                if r > at && next_rising.is_none_or(|best| r < best) {
                    next_rising = Some(r);
                }
            }
            if let Some(s) = ss {
                if s > at && next_setting.is_none_or(|best| s < best) {
                    next_setting = Some(s);
                }
            }
        }
    }

    SunPosition {
        elevation,
        azimuth,
        above_horizon: elevation >= 0.0,
        next_rising,
        next_setting,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn validates_coordinate_bounds() {
        assert!(SolarCoordinates::new(0.0, 0.0).is_ok());
        assert!(SolarCoordinates::new(90.0, -180.0).is_ok());
        assert!(SolarCoordinates::new(91.0, 0.0).is_err());
        assert!(SolarCoordinates::new(0.0, 181.0).is_err());
        assert!(SolarCoordinates::new(f64::NAN, 0.0).is_err());
    }

    #[test]
    fn equinox_at_prime_meridian_equator_matches_noaa() {
        let coords = SolarCoordinates::new(0.0, 0.0).unwrap();
        let noon = Utc.with_ymd_and_hms(2026, 3, 20, 12, 7, 0).unwrap();
        let pos = compute_solar_position(coords, noon);
        assert!(pos.above_horizon);
        assert!(
            pos.elevation > 89.0 && pos.elevation <= 90.0,
            "expected near-zenith elevation at equinox noon, got {}",
            pos.elevation
        );

        let midnight = Utc.with_ymd_and_hms(2026, 3, 20, 0, 7, 0).unwrap();
        let night = compute_solar_position(coords, midnight);
        assert!(!night.above_horizon);
        assert!(night.elevation < -88.0);
    }

    #[test]
    fn summer_solstice_london_sunrise_and_sunset_match_noaa_within_two_minutes() {
        // NOAA Solar Calculator reference for 51.5074 N, 0.1278 W on 2026-06-21:
        // Sunrise ~03:43 UTC, Sunset ~20:21 UTC, Solar Noon elevation ~61.9 deg.
        let london = SolarCoordinates::new(51.5074, -0.1278).unwrap();
        let start = Utc.with_ymd_and_hms(2026, 6, 21, 0, 0, 0).unwrap();
        let pos = compute_solar_position(london, start);
        assert!(!pos.above_horizon);

        let rising = pos
            .next_rising
            .expect("London has sunrise on summer solstice");
        let setting = pos
            .next_setting
            .expect("London has sunset on summer solstice");
        let expected_rise = Utc.with_ymd_and_hms(2026, 6, 21, 3, 43, 0).unwrap();
        let expected_set = Utc.with_ymd_and_hms(2026, 6, 21, 20, 21, 0).unwrap();

        assert!(
            (rising - expected_rise).num_seconds().abs() <= 120,
            "sunrise {rising} diverged from NOAA reference {expected_rise}"
        );
        assert!(
            (setting - expected_set).num_seconds().abs() <= 120,
            "sunset {setting} diverged from NOAA reference {expected_set}"
        );

        let noon = Utc.with_ymd_and_hms(2026, 6, 21, 12, 2, 0).unwrap();
        let noon_pos = compute_solar_position(london, noon);
        assert!(noon_pos.above_horizon);
        assert!(
            (noon_pos.elevation - 61.9).abs() < 0.5,
            "expected noon elevation ~61.9°, got {}",
            noon_pos.elevation
        );
    }

    #[test]
    fn polar_day_and_polar_night_handle_no_horizon_crossings_cleanly() {
        let arctic = SolarCoordinates::new(78.0, 15.0).unwrap();
        let summer = Utc.with_ymd_and_hms(2026, 6, 21, 12, 0, 0).unwrap();
        let summer_pos = compute_solar_position(arctic, summer);
        assert!(summer_pos.above_horizon);
        assert!(summer_pos.elevation > 10.0);
        assert!(summer_pos.next_rising.is_none());
        assert!(summer_pos.next_setting.is_none());

        let winter = Utc.with_ymd_and_hms(2026, 12, 21, 12, 0, 0).unwrap();
        let winter_pos = compute_solar_position(arctic, winter);
        assert!(!winter_pos.above_horizon);
        assert!(winter_pos.elevation < -10.0);
        assert!(winter_pos.next_rising.is_none());
        assert!(winter_pos.next_setting.is_none());
    }
}
