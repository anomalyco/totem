//! Pure psychrometric and thermal-comfort metrics.
//!
//! The adapter consumes a temperature in Celsius and a relative humidity in percent and derives
//! five values with closed-form formulas. Nothing here reads a sensor, a clock or a device; the
//! same pair of numbers always produces the same payload.
//!
//! # Formulas and sources
//!
//! - **Dew point** uses the Magnus formula with `a = 17.62`, `b = 243.12 °C`, the constants
//!   recommended by the World Meteorological Organization for water over the ordinary household
//!   range (Alduchov & Eskridge, 1996, *Improved Magnus form approximation of saturation vapor
//!   pressure*, <https://doi.org/10.1175/1520-0450(1996)035%3C0601:IMFAOS%3E2.0.CO;2>).
//! - **Heat index** uses the Rothfusz regression with the two NOAA corrections, evaluated in
//!   Fahrenheit and converted back to Celsius:
//!   <https://www.wpc.ncep.noaa.gov/html/heatindex_equation.shtml>. It is only defined for the
//!   range NOAA states (at or above 26.7 °C and 40 % relative humidity), so outside that range it
//!   is absent rather than extrapolated.
//! - **Absolute humidity** uses the Magnus saturation pressure and the ideal-gas relationship:
//!   `AH = 6.112 · exp(17.67·T/(T+243.5)) · RH · 2.1674 / (273.15+T)` g/m³. The constants are the
//!   widely used Buck/Magnus set; the result is a mass concentration, not a mixing ratio.
//! - **Frost point** uses the Magnus coefficients over ice, `a = 22.46`, `b = 272.62 °C`, so it
//!   answers "at what surface temperature would frost form" rather than reusing the water dew
//!   point. It is reported only when it is at or below 0 °C.
//! - **Mold risk** is a deliberately simple, documented heuristic, not a medical or building
//!   standard: it combines relative humidity with absolute humidity and excludes temperatures
//!   outside the range in which common indoor moulds grow. See [`mold_risk`].
//!
//! # Limits
//!
//! A reading outside the physical range this module accepts is an error, never a clamped value,
//! so a broken sensor cannot publish a plausible-looking comfort number.

use std::fmt;

/// Schema tag of the derived comfort payload.
pub const THERMAL_COMFORT_SCHEMA_TAG: &str = "thermal_comfort@1";

/// Lowest temperature the psychrometric functions accept, in Celsius.
pub const MIN_TEMPERATURE_CELSIUS: f64 = -60.0;

/// Highest temperature the psychrometric functions accept, in Celsius.
pub const MAX_TEMPERATURE_CELSIUS: f64 = 80.0;

/// Lowest relative humidity the psychrometric functions accept, in percent.
pub const MIN_HUMIDITY_PERCENT: f64 = 0.1;

/// Highest relative humidity the psychrometric functions accept, in percent.
pub const MAX_HUMIDITY_PERCENT: f64 = 100.0;

/// A derived mould-risk band.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MoldRisk {
    /// Conditions do not favour indoor mould growth.
    None,
    /// Marginally favourable.
    Low,
    /// Favourable.
    Moderate,
    /// Strongly favourable.
    High,
}

impl MoldRisk {
    /// The lowercase wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::High => "high",
        }
    }
}

/// Everything that can go wrong computing a comfort payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComfortError {
    /// The temperature was not finite or outside `-60.0..=80.0 °C`.
    InvalidTemperature,
    /// The humidity was not finite or outside `0.1..=100.0 %`.
    InvalidHumidity,
    /// A derived value left the finite range.
    NonFinite,
}

impl fmt::Display for ComfortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTemperature => write!(
                f,
                "temperature must be finite and between {MIN_TEMPERATURE_CELSIUS} and {MAX_TEMPERATURE_CELSIUS} °C"
            ),
            Self::InvalidHumidity => write!(
                f,
                "humidity must be finite and between {MIN_HUMIDITY_PERCENT} and {MAX_HUMIDITY_PERCENT} %"
            ),
            Self::NonFinite => f.write_str("a derived comfort value was not finite"),
        }
    }
}

impl std::error::Error for ComfortError {}

/// A complete derived comfort reading.
#[derive(Debug, Clone, PartialEq)]
pub struct ThermalComfort {
    /// Input temperature in Celsius.
    pub temperature_celsius: f64,
    /// Input relative humidity in percent.
    pub humidity_percent: f64,
    /// Magnus dew point in Celsius.
    pub dew_point_celsius: f64,
    /// NOAA heat index in Celsius, when the input is inside its stated range.
    pub heat_index_celsius: Option<f64>,
    /// Absolute humidity in grams per cubic metre.
    pub absolute_humidity_gm3: f64,
    /// Magnet frost point in Celsius, when frost is possible.
    pub frost_point_celsius: Option<f64>,
    /// Whether the frost point is at or below freezing.
    pub frost_risk: bool,
    /// Mould-risk band.
    pub mold_risk: MoldRisk,
}

impl ThermalComfort {
    /// Serializes to the `thermal_comfort@1` payload with two-decimal rounding.
    #[must_use]
    pub fn to_payload(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert(
            "temperature_celsius".to_string(),
            serde_json::json!(round2(self.temperature_celsius)),
        );
        map.insert(
            "humidity_percent".to_string(),
            serde_json::json!(round2(self.humidity_percent)),
        );
        map.insert(
            "dew_point_celsius".to_string(),
            serde_json::json!(round2(self.dew_point_celsius)),
        );
        map.insert(
            "absolute_humidity_gm3".to_string(),
            serde_json::json!(round2(self.absolute_humidity_gm3)),
        );
        if let Some(value) = self.heat_index_celsius {
            map.insert(
                "heat_index_celsius".to_string(),
                serde_json::json!(round2(value)),
            );
        }
        if let Some(value) = self.frost_point_celsius {
            map.insert(
                "frost_point_celsius".to_string(),
                serde_json::json!(round2(value)),
            );
        }
        map.insert("frost_risk".to_string(), serde_json::json!(self.frost_risk));
        map.insert(
            "mold_risk".to_string(),
            serde_json::json!(self.mold_risk.as_str()),
        );
        serde_json::Value::Object(map)
    }
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn validate(temperature_celsius: f64, humidity_percent: f64) -> Result<(), ComfortError> {
    if !temperature_celsius.is_finite()
        || !(MIN_TEMPERATURE_CELSIUS..=MAX_TEMPERATURE_CELSIUS).contains(&temperature_celsius)
    {
        return Err(ComfortError::InvalidTemperature);
    }
    if !humidity_percent.is_finite()
        || !(MIN_HUMIDITY_PERCENT..=MAX_HUMIDITY_PERCENT).contains(&humidity_percent)
    {
        return Err(ComfortError::InvalidHumidity);
    }
    Ok(())
}

/// Computes the Magnus dew point in Celsius (water coefficients).
///
/// # Errors
///
/// [`ComfortError::InvalidTemperature`] or [`ComfortError::InvalidHumidity`].
pub fn dew_point_celsius(
    temperature_celsius: f64,
    humidity_percent: f64,
) -> Result<f64, ComfortError> {
    validate(temperature_celsius, humidity_percent)?;
    let a = 17.62;
    let b = 243.12;
    let gamma =
        (humidity_percent / 100.0).ln() + a * temperature_celsius / (b + temperature_celsius);
    let dew_point = b * gamma / (a - gamma);
    if dew_point.is_finite() {
        Ok(dew_point)
    } else {
        Err(ComfortError::NonFinite)
    }
}

/// Computes the NOAA heat index in Celsius, when the input is inside its stated range.
///
/// Returns `None` below 26.7 °C or 40 % relative humidity, where NOAA does not define the index.
#[must_use]
pub fn heat_index_celsius(temperature_celsius: f64, humidity_percent: f64) -> Option<f64> {
    if !temperature_celsius.is_finite()
        || !humidity_percent.is_finite()
        || temperature_celsius < 26.7
        || humidity_percent < 40.0
    {
        return None;
    }
    let t = temperature_celsius * 9.0 / 5.0 + 32.0;
    let humidity = humidity_percent;

    let simple = 0.5 * (t + 61.0 + (t - 68.0) * 1.2 + humidity * 0.094);
    let index_f = if (simple + t) / 2.0 >= 80.0 {
        let mut index = -42.379 + 2.049_015_23 * t + 10.143_331_27 * humidity
            - 0.224_755_41 * t * humidity
            - 0.006_837_83 * t * t
            - 0.054_817_17 * humidity * humidity
            + 0.001_228_74 * t * t * humidity
            + 0.000_852_82 * t * humidity * humidity
            - 0.000_001_99 * t * t * humidity * humidity;
        if humidity < 13.0 && (80.0..=112.0).contains(&t) {
            index -= ((13.0 - humidity) / 4.0) * ((17.0 - (t - 95.0).abs()) / 17.0).sqrt();
        } else if humidity > 85.0 && (80.0..=87.0).contains(&t) {
            index += ((humidity - 85.0) / 10.0) * ((87.0 - t) / 5.0);
        }
        index
    } else {
        simple
    };

    let celsius = (index_f - 32.0) * 5.0 / 9.0;
    celsius.is_finite().then_some(celsius)
}

/// Computes absolute humidity in grams per cubic metre.
///
/// # Errors
///
/// [`ComfortError::InvalidTemperature`] or [`ComfortError::InvalidHumidity`].
pub fn absolute_humidity_gm3(
    temperature_celsius: f64,
    humidity_percent: f64,
) -> Result<f64, ComfortError> {
    validate(temperature_celsius, humidity_percent)?;
    let saturation = 6.112 * (17.67 * temperature_celsius / (temperature_celsius + 243.5)).exp();
    let value = saturation * humidity_percent * 2.1674 / (273.15 + temperature_celsius);
    if value.is_finite() {
        Ok(value)
    } else {
        Err(ComfortError::NonFinite)
    }
}

/// Computes the frost point in Celsius with the Magnus coefficients over ice.
///
/// # Errors
///
/// [`ComfortError::InvalidTemperature`] or [`ComfortError::InvalidHumidity`].
pub fn frost_point_celsius(
    temperature_celsius: f64,
    humidity_percent: f64,
) -> Result<f64, ComfortError> {
    validate(temperature_celsius, humidity_percent)?;
    let a = 22.46;
    let b = 272.62;
    let gamma =
        (humidity_percent / 100.0).ln() + a * temperature_celsius / (b + temperature_celsius);
    let frost_point = b * gamma / (a - gamma);
    if frost_point.is_finite() {
        Ok(frost_point)
    } else {
        Err(ComfortError::NonFinite)
    }
}

/// Classifies mould risk from relative and absolute humidity.
///
/// The bands are a transparent heuristic, not a standard:
///
/// | Band | Condition |
/// | --- | --- |
/// | `high` | RH ≥ 75 % or AH ≥ 17 g/m³ |
/// | `moderate` | RH ≥ 65 % or AH ≥ 12 g/m³ |
/// | `low` | RH ≥ 55 % |
/// | `none` | otherwise |
///
/// A temperature below 5 °C or above 40 °C is outside the growth range of the common indoor
/// moulds this heuristic targets and always reports `none`.
#[must_use]
pub fn mold_risk(
    temperature_celsius: f64,
    humidity_percent: f64,
    absolute_humidity: f64,
) -> MoldRisk {
    if !(5.0..=40.0).contains(&temperature_celsius) {
        return MoldRisk::None;
    }
    if humidity_percent >= 75.0 || absolute_humidity >= 17.0 {
        MoldRisk::High
    } else if humidity_percent >= 65.0 || absolute_humidity >= 12.0 {
        MoldRisk::Moderate
    } else if humidity_percent >= 55.0 {
        MoldRisk::Low
    } else {
        MoldRisk::None
    }
}

/// Computes every comfort value from one temperature/humidity pair.
///
/// # Errors
///
/// [`ComfortError`] when either input is outside its accepted range or a derived value is not
/// finite.
pub fn compute(
    temperature_celsius: f64,
    humidity_percent: f64,
) -> Result<ThermalComfort, ComfortError> {
    validate(temperature_celsius, humidity_percent)?;
    let dew_point = dew_point_celsius(temperature_celsius, humidity_percent)?;
    let absolute = absolute_humidity_gm3(temperature_celsius, humidity_percent)?;
    let frost_point = frost_point_celsius(temperature_celsius, humidity_percent)?;
    let frost_risk = frost_point <= 0.0;
    Ok(ThermalComfort {
        temperature_celsius,
        humidity_percent,
        dew_point_celsius: dew_point,
        heat_index_celsius: heat_index_celsius(temperature_celsius, humidity_percent),
        absolute_humidity_gm3: absolute,
        frost_point_celsius: frost_risk.then_some(frost_point),
        frost_risk,
        mold_risk: mold_risk(temperature_celsius, humidity_percent, absolute),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(left: f64, right: f64, tolerance: f64) -> bool {
        (left - right).abs() <= tolerance
    }

    #[test]
    fn dew_point_matches_the_magnus_reference() {
        let dew = dew_point_celsius(20.0, 50.0).unwrap();
        assert!(close(dew, 9.26, 0.05), "dew point was {dew}");
        assert!(dew_point_celsius(0.0, 100.0).unwrap() <= 0.01);
    }

    #[test]
    fn absolute_humidity_matches_the_ideal_gas_reference() {
        let absolute = absolute_humidity_gm3(20.0, 50.0).unwrap();
        assert!(
            close(absolute, 8.64, 0.05),
            "absolute humidity was {absolute}"
        );
        assert!(absolute_humidity_gm3(20.0, 100.0).unwrap() > absolute);
    }

    #[test]
    fn heat_index_is_absent_outside_noaa_range_and_present_inside_it() {
        assert_eq!(heat_index_celsius(20.0, 50.0), None);
        assert_eq!(heat_index_celsius(30.0, 30.0), None);
        let index = heat_index_celsius(30.0, 70.0).unwrap();
        assert!(close(index, 35.5, 1.0), "heat index was {index}");
        assert!(heat_index_celsius(40.0, 80.0).unwrap() > 40.0);
    }

    #[test]
    fn frost_point_is_below_freezing_when_frost_is_possible() {
        let frost = frost_point_celsius(-5.0, 80.0).unwrap();
        assert!(close(frost, -7.58, 0.15), "frost point was {frost}");
        assert!(frost_point_celsius(20.0, 50.0).unwrap() > 0.0);
    }

    #[test]
    fn mold_risk_follows_the_documented_bands() {
        assert_eq!(mold_risk(20.0, 50.0, 8.6), MoldRisk::None);
        assert_eq!(mold_risk(20.0, 58.0, 10.0), MoldRisk::Low);
        assert_eq!(mold_risk(20.0, 66.0, 11.5), MoldRisk::Moderate);
        assert_eq!(mold_risk(20.0, 76.0, 13.0), MoldRisk::High);
        assert_eq!(mold_risk(20.0, 80.0, 18.0), MoldRisk::High);
        assert_eq!(mold_risk(2.0, 90.0, 5.0), MoldRisk::None);
        assert_eq!(mold_risk(45.0, 90.0, 50.0), MoldRisk::None);
    }

    #[test]
    fn a_full_reading_rounds_to_two_decimals() {
        let reading = compute(21.234, 57.89).unwrap();
        let payload = reading.to_payload();
        assert_eq!(payload["temperature_celsius"], 21.23);
        assert_eq!(payload["humidity_percent"], 57.89);
        assert_eq!(payload["mold_risk"], "low");
        assert!(payload["dew_point_celsius"].is_number());
        assert!(payload["absolute_humidity_gm3"].is_number());
    }

    #[test]
    fn frost_fields_appear_only_when_frost_is_possible() {
        let warm = compute(22.0, 50.0).unwrap();
        assert!(!warm.frost_risk);
        assert_eq!(warm.frost_point_celsius, None);
        assert!(warm.to_payload().get("frost_point_celsius").is_none());

        let cold = compute(-4.0, 85.0).unwrap();
        assert!(cold.frost_risk);
        assert!(cold.frost_point_celsius.unwrap() < 0.0);
    }

    #[test]
    fn impossible_inputs_are_refused_not_clamped() {
        assert_eq!(
            compute(f64::NAN, 50.0),
            Err(ComfortError::InvalidTemperature)
        );
        assert_eq!(compute(20.0, 0.0), Err(ComfortError::InvalidHumidity));
        assert_eq!(compute(200.0, 50.0), Err(ComfortError::InvalidTemperature));
        assert_eq!(compute(20.0, 101.0), Err(ComfortError::InvalidHumidity));
    }
}
