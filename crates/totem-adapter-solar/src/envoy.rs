//! Pure Enphase Envoy / IQ Gateway local JSON decoding.
//!
//! An IQ Gateway answers a handful of local HTTP endpoints. This module decodes the two this
//! adapter reads — `/production.json` and `/ivp/meters/readings` — from bytes into readings. It
//! performs no request, holds no token and reads no clock.
//!
//! # Endpoint shapes
//!
//! `/production.json` reports the site's production, consumption and storage as a section per
//! role. Firmware differs in whether a section is an **array** of entries or a single **object**,
//! and in whether consumption is split into a net and a total measurement, so both shapes are
//! accepted and a section that is neither is an error rather than a silent zero.
//!
//! ```json
//! {
//!   "production":  [{ "type": "inverters", "activeCount": 12,
//!                     "readingTime": 1699999999, "wNow": 1234.5, "whLifetime": 1234567.0 }],
//!   "consumption": [{ "type": "eim", "measurementType": "net-consumption",
//!                     "wNow": 567.8, "whLifetime": 2345678.0 }],
//!   "storage":     [{ "type": "acb", "wNow": -120.0, "whLifetime": 34567.0,
//!                     "percentFull": 80 }]
//! }
//! ```
//!
//! `/ivp/meters/readings` reports one entry per revenue-grade meter the gateway has been told
//! about:
//!
//! ```json
//! [{ "eid": 123, "meterType": "net", "readingTime": 1699999999,
//!    "activePower": -123.4, "energyImported": 1000.0, "energyExported": 2000.0,
//!    "voltage": 230.0, "current": 1.2, "frequency": 50.0, "powerFactor": 0.99 }]
//! ```
//!
//! # What is verified and what is inferred
//!
//! Verified from public descriptions of the local API: the two endpoint paths; that
//! `/production.json` carries `production`, `consumption` and `storage` sections with `wNow`,
//! `whLifetime`, `activeCount`, `readingTime` and `percentFull`; that a consumption entry may
//! carry `measurementType`; and that `/ivp/meters/readings` is an array of entries keyed by
//! `meterType`.
//!
//! Inferred, and therefore accepted as aliases rather than relied on: the field spellings
//! `whImported` / `whExported` as alternatives to `energyImported` / `energyExported`, `wNow` as
//! an alternative to `activePower` in a meter entry, `type` as an alternative to `meterType`, and
//! `soc` as an alternative to `percentFull`. A gateway that uses none of them simply yields a
//! reading without that point.
//!
//! # Sources
//!
//! - Enphase, *Accessing IQ Gateway local APIs or local UI with token-based authentication*
//!   (bearer token, self-signed certificate): <https://enphase.com/download/iq-gateway-access-using-token-tech-brief>
//! - Public descriptions of the endpoint payloads, used as a specification only:
//!   <https://github.com/evcc-io/evcc/blob/master/templates/definition/meter/enphase.yaml> and
//!   <https://gr33ndev.github.io/OpenAmpere/en/docs/devices/enphase/iq-gateway.html>

use std::fmt;

use serde_json::Value;

use crate::sanitize::{sanitize_optional, sanitize_text};

/// Local path of the production, consumption and storage summary.
pub const PRODUCTION_PATH: &str = "/production.json";

/// Local path of the per-meter readings array.
pub const METERS_PATH: &str = "/ivp/meters/readings";

/// Largest response body this adapter will decode, in bytes.
pub const MAX_ENVOY_BODY_BYTES: usize = 512 * 1024;

/// Most meter entries a readings array may carry.
pub const MAX_METER_ENTRIES: usize = 16;

/// Everything that can go wrong decoding an Envoy response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvoyError {
    /// The body was larger than [`MAX_ENVOY_BODY_BYTES`].
    TooLarge {
        /// Bytes that arrived.
        len: usize,
    },
    /// The body was not the JSON this endpoint is documented to return.
    Malformed {
        /// A sanitized description of what went wrong.
        message: String,
    },
    /// A documented section was absent from `/production.json`.
    MissingSection {
        /// The section that was missing.
        section: &'static str,
    },
    /// A section was present but was neither an array nor an object.
    BadSectionShape {
        /// The section that was unusable.
        section: &'static str,
    },
    /// The readings array carried more than [`MAX_METER_ENTRIES`] entries.
    TooManyMeters {
        /// The limit that was reached.
        limit: usize,
    },
}

impl fmt::Display for EnvoyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len } => write!(
                f,
                "response of {len} bytes exceeds the {MAX_ENVOY_BODY_BYTES}-byte cap"
            ),
            Self::Malformed { message } => write!(f, "unreadable Envoy response: {message}"),
            Self::MissingSection { section } => {
                write!(f, "the response carries no {section} section")
            }
            Self::BadSectionShape { section } => {
                write!(f, "the {section} section is neither an array nor an object")
            }
            Self::TooManyMeters { limit } => {
                write!(f, "the readings array carries more than {limit} meters")
            }
        }
    }
}

impl std::error::Error for EnvoyError {}

/// Which role a revenue-grade meter plays at the site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EnvoyMeterKind {
    /// The meter type was absent or unrecognised.
    #[default]
    Unknown,
    /// A meter at the grid connection point.
    Net,
    /// A meter on the photovoltaic production circuit.
    Production,
    /// A meter on the site load circuit.
    Consumption,
}

impl EnvoyMeterKind {
    /// Classifies a `meterType` string.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "net" => Self::Net,
            "production" => Self::Production,
            "consumption" => Self::Consumption,
            _ => Self::Unknown,
        }
    }

    /// The stable lowercase spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Net => "net",
            Self::Production => "production",
            Self::Consumption => "consumption",
        }
    }
}

/// One entry of `/ivp/meters/readings`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct EnvoyMeterReading {
    /// Which role the meter plays.
    pub kind: EnvoyMeterKind,
    /// The measurement type, when the entry declares one.
    pub measurement_type: Option<String>,
    /// Instantaneous active power in watts.
    pub active_power_w: Option<f64>,
    /// Imported energy in watt-hours.
    pub energy_imported_wh: Option<f64>,
    /// Exported energy in watt-hours.
    pub energy_exported_wh: Option<f64>,
    /// Voltage in volts.
    pub voltage_v: Option<f64>,
    /// Current in amperes.
    pub current_a: Option<f64>,
    /// Grid frequency in hertz.
    pub frequency_hz: Option<f64>,
    /// Power factor, unitless.
    pub power_factor: Option<f64>,
    /// The device's own reading time, in epoch seconds.
    pub reading_time: Option<i64>,
}

/// One decoded `/production.json` document.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct EnvoyProduction {
    /// Instantaneous photovoltaic production in watts.
    pub production_w: Option<f64>,
    /// Lifetime photovoltaic production in watt-hours.
    pub production_wh: Option<f64>,
    /// Instantaneous total site consumption in watts.
    pub consumption_w: Option<f64>,
    /// Lifetime total site consumption in watt-hours.
    pub consumption_wh: Option<f64>,
    /// Instantaneous net consumption (import minus export) in watts.
    pub net_consumption_w: Option<f64>,
    /// Lifetime net consumption in watt-hours.
    pub net_consumption_wh: Option<f64>,
    /// Instantaneous battery power in watts; positive charges, negative discharges.
    pub storage_w: Option<f64>,
    /// Lifetime battery throughput in watt-hours.
    pub storage_wh: Option<f64>,
    /// Battery state of charge as a percentage in `0.0..=100.0`.
    pub storage_soc_percent: Option<f64>,
    /// Microinverters reporting, when the gateway counts them.
    pub active_inverters: Option<u32>,
    /// The device's own reading time, in epoch seconds.
    pub reading_time: Option<i64>,
}

/// Reads the first present key as a finite number.
fn number(entry: &Value, keys: &[&str]) -> Option<f64> {
    keys.iter().find_map(|key| {
        entry
            .get(*key)
            .and_then(Value::as_f64)
            .filter(|value| value.is_finite())
    })
}

/// Reads the first present key as an integer.
fn integer(entry: &Value, keys: &[&str]) -> Option<i64> {
    keys.iter()
        .find_map(|key| entry.get(*key).and_then(Value::as_i64))
}

/// Reads the first present key as sanitized text.
fn text(entry: &Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| entry.get(*key).and_then(Value::as_str))
        .and_then(sanitize_optional)
}

/// Normalises a section into a list of entries.
///
/// # Errors
///
/// [`EnvoyError::BadSectionShape`] when the section is neither an array nor an object.
fn section_entries(value: &Value, section: &'static str) -> Result<Vec<Value>, EnvoyError> {
    match value.get(section) {
        Some(Value::Array(entries)) => Ok(entries.clone()),
        Some(entry @ Value::Object(_)) => Ok(vec![entry.clone()]),
        Some(_) => Err(EnvoyError::BadSectionShape { section }),
        None => Err(EnvoyError::MissingSection { section }),
    }
}

/// Decodes a response body as JSON.
///
/// # Errors
///
/// [`EnvoyError::TooLarge`] or [`EnvoyError::Malformed`].
fn decode_body(body: &[u8]) -> Result<Value, EnvoyError> {
    if body.len() > MAX_ENVOY_BODY_BYTES {
        return Err(EnvoyError::TooLarge { len: body.len() });
    }
    serde_json::from_slice(body).map_err(|err| EnvoyError::Malformed {
        message: sanitize_text(&err.to_string()),
    })
}

/// Decodes `/production.json`.
///
/// # Errors
///
/// Any variant of [`EnvoyError`].
pub fn parse_production(body: &[u8]) -> Result<EnvoyProduction, EnvoyError> {
    let document = decode_body(body)?;
    let production = section_entries(&document, "production")?;
    // A gateway without a consumption meter omits the section entirely, which is a legitimate
    // installation rather than a broken response.
    let consumption = match section_entries(&document, "consumption") {
        Ok(entries) => entries,
        Err(EnvoyError::MissingSection { .. }) => Vec::new(),
        Err(err) => return Err(err),
    };
    let storage = match section_entries(&document, "storage") {
        Ok(entries) => entries,
        Err(EnvoyError::MissingSection { .. }) => Vec::new(),
        Err(err) => return Err(err),
    };

    let mut out = EnvoyProduction::default();

    for entry in &production {
        if out.production_w.is_none() {
            out.production_w = number(entry, &["wNow"]);
        }
        if out.production_wh.is_none() {
            out.production_wh = number(entry, &["whLifetime"]);
        }
        if out.active_inverters.is_none() {
            out.active_inverters =
                integer(entry, &["activeCount"]).and_then(|count| u32::try_from(count).ok());
        }
        if out.reading_time.is_none() {
            out.reading_time = integer(entry, &["readingTime"]);
        }
    }

    for entry in &consumption {
        let measurement = text(entry, &["measurementType"]).unwrap_or_default();
        let watts = number(entry, &["wNow"]);
        let lifetime = number(entry, &["whLifetime"]);
        if measurement.eq_ignore_ascii_case("net-consumption") {
            out.net_consumption_w = out.net_consumption_w.or(watts);
            out.net_consumption_wh = out.net_consumption_wh.or(lifetime);
        } else {
            out.consumption_w = out.consumption_w.or(watts);
            out.consumption_wh = out.consumption_wh.or(lifetime);
            if out.reading_time.is_none() {
                out.reading_time = integer(entry, &["readingTime"]);
            }
        }
    }

    for entry in &storage {
        out.storage_w = out.storage_w.or_else(|| number(entry, &["wNow"]));
        out.storage_wh = out.storage_wh.or_else(|| number(entry, &["whLifetime"]));
        out.storage_soc_percent = out
            .storage_soc_percent
            .or_else(|| number(entry, &["percentFull", "soc"]));
    }

    Ok(out)
}

/// Decodes `/ivp/meters/readings`.
///
/// # Errors
///
/// Any variant of [`EnvoyError`].
pub fn parse_meters(body: &[u8]) -> Result<Vec<EnvoyMeterReading>, EnvoyError> {
    let document = decode_body(body)?;
    let entries = document.as_array().ok_or_else(|| EnvoyError::Malformed {
        message: "the readings document is not an array".to_string(),
    })?;
    if entries.len() > MAX_METER_ENTRIES {
        return Err(EnvoyError::TooManyMeters {
            limit: MAX_METER_ENTRIES,
        });
    }

    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        if !entry.is_object() {
            return Err(EnvoyError::Malformed {
                message: "a readings entry is not an object".to_string(),
            });
        }
        let kind = text(entry, &["meterType", "type"])
            .map(|raw| EnvoyMeterKind::parse(&raw))
            .unwrap_or_default();
        out.push(EnvoyMeterReading {
            kind,
            measurement_type: text(entry, &["measurementType"]),
            active_power_w: number(entry, &["activePower", "wNow"]),
            energy_imported_wh: number(entry, &["energyImported", "whImported"]),
            energy_exported_wh: number(entry, &["energyExported", "whExported"]),
            voltage_v: number(entry, &["voltage"]),
            current_a: number(entry, &["current"]),
            frequency_hz: number(entry, &["frequency"]),
            power_factor: number(entry, &["powerFactor"]),
            reading_time: integer(entry, &["readingTime"]),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRODUCTION_BODY: &str = r#"{
        "production": [{ "type": "inverters", "activeCount": 12,
                         "readingTime": 1699999999, "wNow": 1234.5, "whLifetime": 1234567.0 }],
        "consumption": [
            { "type": "eim", "measurementType": "net-consumption",
              "readingTime": 1699999999, "wNow": 567.8, "whLifetime": 2345678.0 },
            { "type": "eim", "measurementType": "total-consumption",
              "readingTime": 1699999999, "wNow": 1802.3, "whLifetime": 3456789.0 }
        ],
        "storage": [{ "type": "acb", "activeCount": 1, "readingTime": 1699999999,
                      "wNow": -120.0, "whLifetime": 34567.0, "percentFull": 80 }]
    }"#;

    #[test]
    fn decodes_the_documented_production_document() {
        let reading = parse_production(PRODUCTION_BODY.as_bytes()).expect("a reading");
        assert_eq!(reading.production_w, Some(1_234.5));
        assert_eq!(reading.production_wh, Some(1_234_567.0));
        assert_eq!(reading.active_inverters, Some(12));
        assert_eq!(reading.reading_time, Some(1_699_999_999));
        assert_eq!(reading.net_consumption_w, Some(567.8));
        assert_eq!(reading.net_consumption_wh, Some(2_345_678.0));
        assert_eq!(reading.consumption_w, Some(1_802.3));
        assert_eq!(reading.consumption_wh, Some(3_456_789.0));
        assert_eq!(reading.storage_w, Some(-120.0));
        assert_eq!(reading.storage_wh, Some(34_567.0));
        assert_eq!(reading.storage_soc_percent, Some(80.0));
    }

    #[test]
    fn accepts_the_older_object_shaped_sections() {
        let body = br#"{
            "production": { "type": "inverters", "wNow": 900.0, "whLifetime": 9000.0 },
            "consumption": { "type": "eim", "wNow": 400.0, "whLifetime": 4000.0 }
        }"#;
        let reading = parse_production(body).expect("a reading");
        assert_eq!(reading.production_w, Some(900.0));
        assert_eq!(reading.consumption_w, Some(400.0));
        assert_eq!(reading.storage_w, None);
        assert_eq!(reading.storage_soc_percent, None);
    }

    #[test]
    fn refuses_a_missing_or_misshapen_section() {
        assert_eq!(
            parse_production(br#"{ "consumption": [] }"#),
            Err(EnvoyError::MissingSection {
                section: "production"
            })
        );
        assert_eq!(
            parse_production(br#"{ "production": 7 }"#),
            Err(EnvoyError::BadSectionShape {
                section: "production"
            })
        );
        assert!(matches!(
            parse_production(b"not json"),
            Err(EnvoyError::Malformed { .. })
        ));
        let oversized = vec![b' '; MAX_ENVOY_BODY_BYTES + 1];
        assert_eq!(
            parse_production(&oversized),
            Err(EnvoyError::TooLarge {
                len: MAX_ENVOY_BODY_BYTES + 1
            })
        );
    }

    #[test]
    fn decodes_the_documented_meter_readings() {
        let body = br#"[
            { "eid": 1, "meterType": "net", "readingTime": 1699999999,
              "activePower": -123.4, "energyImported": 1000.0, "energyExported": 2000.0,
              "voltage": 230.0, "current": 1.2, "frequency": 50.0, "powerFactor": 0.99 },
            { "eid": 2, "meterType": "production", "readingTime": 1699999999,
              "activePower": 2500.0, "energyImported": 0.0, "energyExported": 90000.0 }
        ]"#;
        let meters = parse_meters(body).expect("readings");
        assert_eq!(meters.len(), 2);
        assert_eq!(meters[0].kind, EnvoyMeterKind::Net);
        assert_eq!(meters[0].active_power_w, Some(-123.4));
        assert_eq!(meters[0].energy_imported_wh, Some(1_000.0));
        assert_eq!(meters[0].energy_exported_wh, Some(2_000.0));
        assert_eq!(meters[0].voltage_v, Some(230.0));
        assert_eq!(meters[0].current_a, Some(1.2));
        assert_eq!(meters[0].frequency_hz, Some(50.0));
        assert_eq!(meters[0].power_factor, Some(0.99));
        assert_eq!(meters[1].kind, EnvoyMeterKind::Production);
        assert_eq!(meters[1].energy_exported_wh, Some(90_000.0));
        assert_eq!(meters[1].voltage_v, None);
    }

    #[test]
    fn accepts_the_inferred_field_aliases() {
        let body = br#"[{ "type": "net", "wNow": -50.0,
                         "whImported": 10.0, "whExported": 20.0 }]"#;
        let meters = parse_meters(body).expect("readings");
        assert_eq!(meters[0].kind, EnvoyMeterKind::Net);
        assert_eq!(meters[0].active_power_w, Some(-50.0));
        assert_eq!(meters[0].energy_imported_wh, Some(10.0));
        assert_eq!(meters[0].energy_exported_wh, Some(20.0));

        let soc = br#"{ "production": { "wNow": 1.0 },
                        "storage": { "wNow": 0.0, "soc": 42.5 } }"#;
        let reading = parse_production(soc).expect("a reading");
        assert_eq!(reading.storage_soc_percent, Some(42.5));
    }

    #[test]
    fn refuses_a_readings_document_that_is_not_an_array_of_objects() {
        assert!(matches!(
            parse_meters(br#"{ "meters": [] }"#),
            Err(EnvoyError::Malformed { .. })
        ));
        assert!(matches!(
            parse_meters(b"[1, 2]"),
            Err(EnvoyError::Malformed { .. })
        ));

        let many = format!("[{}]", vec!["{}"; MAX_METER_ENTRIES + 1].join(","));
        assert_eq!(
            parse_meters(many.as_bytes()),
            Err(EnvoyError::TooManyMeters {
                limit: MAX_METER_ENTRIES
            })
        );
    }

    #[test]
    fn classifies_meter_types() {
        assert_eq!(EnvoyMeterKind::parse("net"), EnvoyMeterKind::Net);
        assert_eq!(EnvoyMeterKind::parse(" NET "), EnvoyMeterKind::Net);
        assert_eq!(
            EnvoyMeterKind::parse("production"),
            EnvoyMeterKind::Production
        );
        assert_eq!(
            EnvoyMeterKind::parse("consumption"),
            EnvoyMeterKind::Consumption
        );
        assert_eq!(EnvoyMeterKind::parse("grid"), EnvoyMeterKind::Unknown);
        assert_eq!(EnvoyMeterKind::Unknown.as_str(), "unknown");
    }

    #[test]
    fn non_numeric_and_absent_numbers_are_dropped() {
        // A gateway that quotes a number, or omits it, yields no point rather than a zero.
        let body = br#"{ "production": { "wNow": "1234.5", "whLifetime": 5.0 } }"#;
        let reading = parse_production(body).expect("a reading");
        assert_eq!(reading.production_w, None);
        assert_eq!(reading.production_wh, Some(5.0));

        let nulled = br#"{ "production": { "wNow": null, "whLifetime": 5.0 } }"#;
        assert_eq!(
            parse_production(nulled).expect("a reading").production_w,
            None
        );
    }
}
