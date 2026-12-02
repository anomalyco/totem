//! The pure weather codec.
//!
//! Everything in this module is a function from values to values:
//!
//! ```text
//!   poll:     (status, bytes)               -> [ThingDelta]
//!   command:  (ThingKey, WeatherCommand)    -> HttpSpec   (always unsupported: read-only)
//! ```
//!
//! There is no request, no runtime, no credential, no clock and no lock here. The host performs
//! the [`HttpSpec`] this codec describes, and applies the deltas that come back. The codec
//! therefore replays exactly: the same bytes always produce the same deltas, which is what the
//! unit tests below assert.
//!
//! # Configuration is validated before any socket exists
//!
//! [`WeatherCodec::new`] and [`WeatherCodec::with_key`] build and validate the poll request once,
//! at construction. A coordinate outside the Earth's range, a forecast path that is not a single
//! safe relative path, or a key that is not a valid [`ThingKey`] is rejected there, so a bad
//! configuration cannot survive into a running adapter.
//!
//! # Read-only by construction
//!
//! A weather forecast cannot be actuated. [`PollAdapter::encode_command`] therefore always
//! returns [`AlgebraError::UnsupportedCommand`], so even a host that wires a command schema in
//! spite of [`crate::host::build_weather_interpreter`] (which refuses to) gets a correlated
//! `adapter.error@1` (`unsupported_command`) response instead of a request that pretends to have
//! worked. That is defence in depth: the builder is what keeps a read-only adapter from accepting
//! requests at all, and this method is what keeps it read-only if the builder is bypassed.

use serde::{Deserialize, Serialize};

use totem_adapter_sdk::pure::{
    AlgebraError, HttpSpec, PollAdapter, SchemaTag, ThingDelta, ThingKey,
};

use super::metno;
use super::nws;
use super::schema::{WeatherReading, WEATHER_SCHEMA_TAG};

/// The thing key the codec projects onto unless the host names another one.
pub const DEFAULT_THING_KEY: &str = "forecast";

/// The relative path of the Met.no Locationforecast 2.0 `compact` endpoint.
pub const METNO_FORECAST_PATH: &str = "/weatherapi/locationforecast/2.0/compact";

/// The `User-Agent` this adapter identifies itself with.
///
/// Met.no's terms of service require a `User-Agent` that identifies the client, and the National
/// Weather Service asks for one too. The value is a fixed, neutral product token: it carries no
/// contact detail, no host name and no credential, and it is a constant so a recorded poll
/// replays byte-for-byte. `User-Agent` is an ordinary header an adapter may set — the host owns
/// only the credential and transport headers.
pub const USER_AGENT: &str = "totem-weather/0.1";

/// Maximum length, in characters, of a configured forecast path.
pub const MAX_FORECAST_PATH_CHARS: usize = 256;

/// Which service a codec polls, and where.
#[derive(Debug, Clone, PartialEq)]
pub enum WeatherProvider {
    /// Met.no Locationforecast 2.0, for one geographic point.
    MetNo {
        /// Latitude in degrees, `-90.0..=90.0`.
        latitude: f64,
        /// Longitude in degrees, `-180.0..=180.0`.
        longitude: f64,
    },
    /// A National Weather Service forecast document, at a configured relative path.
    Nws {
        /// Relative path of the forecast endpoint, for example
        /// `/gridpoints/EXAMPLE/1,1/forecast`.
        forecast_path: String,
    },
}

/// The only command shape a read-only weather thing accepts from a flow.
///
/// The struct exists so a request can be *parsed* and then refused with a clear reason, rather
/// than failing as a malformed payload. Unknown fields are rejected, so a typo cannot be mistaken
/// for an understood command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeatherCommand {
    /// The requested action, for example `refresh`. No action is supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

/// The pure weather codec: a [`PollAdapter`] that projects one forecast onto one thing.
#[derive(Debug, Clone)]
pub struct WeatherCodec {
    provider: WeatherProvider,
    key: ThingKey,
    spec: HttpSpec,
}

impl WeatherCodec {
    /// Creates a codec that projects onto [`DEFAULT_THING_KEY`].
    ///
    /// # Errors
    ///
    /// [`AlgebraError`] when the provider configuration or the default key is not valid.
    pub fn new(provider: WeatherProvider) -> Result<Self, AlgebraError> {
        Self::with_key(provider, DEFAULT_THING_KEY)
    }

    /// Creates a codec that projects onto `key`.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::InvalidKey`] when `key` is not a valid relative thing key, or
    /// [`AlgebraError::InvalidHttpSpec`] when the provider configuration is out of range or
    /// would not survive [`HttpSpec::validate`].
    pub fn with_key(provider: WeatherProvider, key: impl AsRef<str>) -> Result<Self, AlgebraError> {
        let key = ThingKey::new(key)?;
        let spec = provider_spec(&provider)?;
        Ok(Self {
            provider,
            key,
            spec,
        })
    }

    /// The provider this codec polls.
    #[must_use]
    pub fn provider(&self) -> &WeatherProvider {
        &self.provider
    }

    /// The thing key this codec projects onto.
    #[must_use]
    pub fn key(&self) -> &ThingKey {
        &self.key
    }
}

impl PollAdapter for WeatherCodec {
    type State = ();
    type Command = WeatherCommand;

    fn poll_spec(&self) -> HttpSpec {
        self.spec.clone()
    }

    fn decode_poll(
        &self,
        _state: &Self::State,
        status: u16,
        body: &[u8],
    ) -> Result<(Self::State, Vec<ThingDelta>), AlgebraError> {
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("weather poll returned HTTP {status}"),
            });
        }

        let reading = match &self.provider {
            WeatherProvider::MetNo { .. } => metno::decode(body),
            WeatherProvider::Nws { .. } => nws::decode(body),
        }
        .map_err(|err| AlgebraError::Decode {
            message: err.message(),
        })?;

        Ok((
            (),
            vec![ThingDelta::Upsert {
                key: self.key.clone(),
                schemas: vec![SchemaTag::new(WEATHER_SCHEMA_TAG)?],
                state: reading_value(&reading)?,
            }],
        ))
    }

    fn encode_command(
        &self,
        _state: &Self::State,
        key: &ThingKey,
        _cmd: Self::Command,
    ) -> Result<HttpSpec, AlgebraError> {
        Err(AlgebraError::UnsupportedCommand {
            message: format!(
                "weather is read-only: '{key}' accepts no commands; \
                 the forecast is refreshed by the host's poll schedule"
            ),
        })
    }
}

/// Serializes one reading into the JSON state a delta carries.
fn reading_value(reading: &WeatherReading) -> Result<serde_json::Value, AlgebraError> {
    serde_json::to_value(reading).map_err(|err| AlgebraError::Encode {
        message: err.to_string(),
    })
}

/// Builds and validates the poll request for one provider.
fn provider_spec(provider: &WeatherProvider) -> Result<HttpSpec, AlgebraError> {
    let spec = match provider {
        WeatherProvider::MetNo {
            latitude,
            longitude,
        } => {
            validate_coordinate(*latitude, -90.0, 90.0, "latitude")?;
            validate_coordinate(*longitude, -180.0, 180.0, "longitude")?;
            HttpSpec::get(METNO_FORECAST_PATH)
                .with_query("lat", format_coordinate(*latitude))
                .with_query("lon", format_coordinate(*longitude))
                .with_header("User-Agent", USER_AGENT)
        }
        WeatherProvider::Nws { forecast_path } => {
            validate_forecast_path(forecast_path)?;
            HttpSpec::get(forecast_path.clone())
                .with_header("Accept", "application/geo+json")
                .with_header("User-Agent", USER_AGENT)
        }
    };

    spec.validate()?;
    Ok(spec)
}

/// Requires a finite coordinate inside `min..=max`.
fn validate_coordinate(value: f64, min: f64, max: f64, name: &str) -> Result<(), AlgebraError> {
    if !value.is_finite() || value < min || value > max {
        return Err(AlgebraError::InvalidHttpSpec {
            reason: format!("{name} must be a finite number within {min}..={max}, got {value}"),
        });
    }
    Ok(())
}

/// Renders a coordinate with four decimal places, which is about eleven metres and keeps the
/// query string short and stable.
fn format_coordinate(value: f64) -> String {
    format!("{value:.4}")
}

/// Requires a relative forecast path that cannot climb out of the granted prefix.
///
/// [`HttpSpec::validate`] performs the full check; this adds the two rules a forecast path must
/// satisfy beyond it: a bounded length, and no `..` anywhere, not merely as a whole segment.
fn validate_forecast_path(path: &str) -> Result<(), AlgebraError> {
    if path.is_empty() {
        return Err(invalid_path(path, "forecast_path must not be empty"));
    }
    if path.chars().count() > MAX_FORECAST_PATH_CHARS {
        return Err(invalid_path(
            path,
            &format!("forecast_path must be at most {MAX_FORECAST_PATH_CHARS} characters"),
        ));
    }
    if !path.starts_with('/') {
        return Err(invalid_path(path, "forecast_path must start with '/'"));
    }
    if path.contains("..") {
        return Err(invalid_path(path, "forecast_path must not contain '..'"));
    }
    Ok(())
}

fn invalid_path(path: &str, reason: &str) -> AlgebraError {
    AlgebraError::InvalidHttpSpec {
        reason: format!("{reason} (got {path:?})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::MAX_BODY_BYTES;

    const METNO_BODY: &[u8] = br#"{
        "properties": { "timeseries": [
            { "time": "2026-01-01T00:00:00Z", "data": {
                "instant": { "details": {
                    "air_temperature": 3.1,
                    "relative_humidity": 82.0,
                    "wind_speed": 4.2
                } },
                "next_1_hours": {
                    "summary": { "symbol_code": "partlycloudy_day" },
                    "details": { "precipitation_amount": 0.2 }
                }
            } },
            { "time": "2026-01-01T01:00:00Z", "data": {
                "instant": { "details": { "air_temperature": 2.9 } },
                "next_1_hours": { "summary": { "symbol_code": "cloudy" } }
            } }
        ] }
    }"#;

    const NWS_BODY: &[u8] = br#"{
        "properties": { "periods": [
            { "name": "Tonight",
              "startTime": "2026-01-01T18:00:00-05:00",
              "endTime": "2026-01-02T06:00:00-05:00",
              "isDaytime": false,
              "temperature": 34,
              "temperatureUnit": "F",
              "windSpeed": "7 mph",
              "probabilityOfPrecipitation": { "unitCode": "wmoUnit:percent", "value": 20 },
              "shortForecast": "Partly Cloudy" },
            { "name": "Friday",
              "startTime": "2026-01-02T06:00:00-05:00",
              "isDaytime": true,
              "temperature": 41,
              "temperatureUnit": "F",
              "windSpeed": "5 to 10 mph",
              "shortForecast": "Mostly Sunny" }
        ] }
    }"#;

    fn metno() -> WeatherCodec {
        WeatherCodec::new(WeatherProvider::MetNo {
            latitude: 12.3456,
            longitude: -45.6789,
        })
        .expect("valid met.no configuration")
    }

    fn nws() -> WeatherCodec {
        WeatherCodec::new(WeatherProvider::Nws {
            forecast_path: "/gridpoints/EXAMPLE/1,1/forecast".to_string(),
        })
        .expect("valid NWS configuration")
    }

    fn upserts(deltas: &[ThingDelta]) -> Vec<(String, serde_json::Value)> {
        deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Upsert { key, state, .. } => {
                    Some((key.as_str().to_string(), state.clone()))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn both_providers_describe_a_request_the_host_will_accept() {
        let metno_spec = metno().poll_spec();
        assert_eq!(metno_spec.relative_path, METNO_FORECAST_PATH);
        assert_eq!(metno_spec.method.as_str(), "GET");
        assert_eq!(
            metno_spec.query,
            vec![
                ("lat".to_string(), "12.3456".to_string()),
                ("lon".to_string(), "-45.6789".to_string())
            ]
        );
        assert_eq!(
            metno_spec.headers,
            vec![("User-Agent".to_string(), USER_AGENT.to_string())]
        );
        metno_spec.validate().expect("met.no spec is host-safe");

        let nws_spec = nws().poll_spec();
        assert_eq!(nws_spec.relative_path, "/gridpoints/EXAMPLE/1,1/forecast");
        assert_eq!(
            nws_spec.headers,
            vec![
                ("Accept".to_string(), "application/geo+json".to_string()),
                ("User-Agent".to_string(), USER_AGENT.to_string())
            ]
        );
        nws_spec.validate().expect("NWS spec is host-safe");
    }

    #[test]
    fn out_of_range_coordinates_are_rejected_before_any_socket_exists() {
        for (latitude, longitude) in [
            (90.5, 0.0),
            (-90.5, 0.0),
            (0.0, 180.5),
            (0.0, -180.5),
            (f64::NAN, 0.0),
            (0.0, f64::INFINITY),
            (f64::NEG_INFINITY, 0.0),
        ] {
            let err = WeatherCodec::new(WeatherProvider::MetNo {
                latitude,
                longitude,
            })
            .expect_err("an impossible coordinate must be rejected");
            assert!(
                matches!(err, AlgebraError::InvalidHttpSpec { .. }),
                "{latitude}/{longitude} gave {err:?}"
            );
        }

        for (latitude, longitude) in [(90.0, 180.0), (-90.0, -180.0), (0.0, 0.0)] {
            WeatherCodec::new(WeatherProvider::MetNo {
                latitude,
                longitude,
            })
            .expect("the extremes of the range are valid");
        }
    }

    #[test]
    fn hostile_forecast_paths_are_rejected() {
        for path in [
            "",
            "gridpoints/EXAMPLE/1,1/forecast",
            "//evil.example/forecast",
            "https://evil.example/forecast",
            "/gridpoints/../../admin",
            "/gridpoints/EXAMPLE/../../../etc/passwd",
            "/gridpoints/%2e%2e/admin",
            "/gridpoints/EXAMPLE/1,1/forecast?x=1",
            "/gridpoints/EXAMPLE/1,1/forecast#frag",
            "/gridpoints/EXAMPLE/1,1/forecast\r\nHost: evil",
            "/gridpoints/@evil.example/forecast",
            "/gridpoints/EXAMPLE/1,1/forecast;v=2",
        ] {
            let err = WeatherCodec::new(WeatherProvider::Nws {
                forecast_path: path.to_string(),
            })
            .expect_err("a hostile path must be rejected");
            assert!(
                matches!(err, AlgebraError::InvalidHttpSpec { .. }),
                "{path:?} gave {err:?}"
            );
        }

        let long = format!("/{}", "a".repeat(MAX_FORECAST_PATH_CHARS));
        assert!(WeatherCodec::new(WeatherProvider::Nws {
            forecast_path: long
        })
        .is_err());
    }

    #[test]
    fn a_key_that_is_not_one_safe_relative_path_is_rejected() {
        for key in [
            "",
            "/forecast",
            "forecast/",
            "locations/../escape",
            "loca tions",
        ] {
            assert!(
                WeatherCodec::with_key(
                    WeatherProvider::MetNo {
                        latitude: 0.0,
                        longitude: 0.0
                    },
                    key
                )
                .is_err(),
                "{key:?} must be rejected"
            );
        }

        let codec = WeatherCodec::with_key(
            WeatherProvider::MetNo {
                latitude: 0.0,
                longitude: 0.0,
            },
            "locations/zone-a",
        )
        .expect("a safe nested key is accepted");
        assert_eq!(codec.key().as_str(), "locations/zone-a");
    }

    #[test]
    fn a_metno_response_becomes_one_weather_upsert() {
        let codec = metno();
        let (_, deltas) = codec
            .decode_poll(&(), 200, METNO_BODY)
            .expect("valid poll response");

        assert_eq!(deltas.len(), 1);
        match &deltas[0] {
            ThingDelta::Upsert {
                key,
                schemas,
                state,
            } => {
                assert_eq!(key.as_str(), DEFAULT_THING_KEY);
                assert_eq!(
                    schemas,
                    &vec![SchemaTag::new(WEATHER_SCHEMA_TAG).expect("schema tag")]
                );
                assert_eq!(state["condition"], "partly_cloudy");
                assert_eq!(state["temperature_c"], 3.1);
                assert_eq!(state["humidity_pct"], 82.0);
                assert_eq!(state["wind_mps"], 4.2);
                assert_eq!(state["precip_mm"], 0.2);
                assert_eq!(state["valid_time"], "2026-01-01T00:00:00Z");
                assert_eq!(state["hourly_forecast"][0]["condition"], "cloudy");
                assert_eq!(state["hourly_forecast"][0]["time"], "2026-01-01T01:00:00Z");
            }
            other => panic!("a poll only upserts: {other:?}"),
        }
    }

    #[test]
    fn an_nws_response_becomes_one_weather_upsert() {
        let codec = nws();
        let (_, deltas) = codec
            .decode_poll(&(), 200, NWS_BODY)
            .expect("valid poll response");

        assert_eq!(deltas.len(), 1);
        let state = match &deltas[0] {
            ThingDelta::Upsert { state, .. } => state.clone(),
            other => panic!("a poll only upserts: {other:?}"),
        };
        assert_eq!(state["condition"], "partly_cloudy");
        assert!(state.get("humidity_pct").is_none());
        assert!(state.get("precip_mm").is_none());
        assert_eq!(state["valid_time"], "2026-01-01T18:00:00-05:00");
        assert_eq!(state["hourly_forecast"][0]["condition"], "clear");
        assert_eq!(
            state["hourly_forecast"][0]["time"],
            "2026-01-02T06:00:00-05:00"
        );
    }

    #[test]
    fn a_forecast_without_a_usable_instant_carries_no_time_at_all() {
        let body = br#"{"properties":{"timeseries":[
            {"time":"not an instant","data":{"instant":{"details":{"air_temperature":1.0}}}},
            {"time":"2026-01-01T01:00:00Z","data":{"instant":{"details":{"air_temperature":2.0}}}}
        ]}}"#;
        let (_, deltas) = metno()
            .decode_poll(&(), 200, body)
            .expect("a document with a mangled instant still decodes");
        let state = match &deltas[0] {
            ThingDelta::Upsert { state, .. } => state.clone(),
            other => panic!("a poll only upserts: {other:?}"),
        };

        assert!(state.get("valid_time").is_none());
        assert_eq!(state["hourly_forecast"].as_array().map(Vec::len), Some(1));
        assert_eq!(state["hourly_forecast"][0]["time"], "2026-01-01T01:00:00Z");
    }

    #[test]
    fn the_codec_is_a_function_so_replay_is_exact() {
        for (codec, body) in [(metno(), METNO_BODY), (nws(), NWS_BODY)] {
            let first = codec.decode_poll(&(), 200, body).expect("first decode");
            let second = codec.decode_poll(&(), 200, body).expect("second decode");
            assert_eq!(first, second);
            assert_eq!(upserts(&first.1), upserts(&second.1));
        }
    }

    #[test]
    fn a_configured_key_is_the_key_the_delta_carries() {
        let codec = WeatherCodec::with_key(
            WeatherProvider::MetNo {
                latitude: 1.0,
                longitude: 2.0,
            },
            "locations/zone-a",
        )
        .expect("valid configuration");
        let (_, deltas) = codec
            .decode_poll(&(), 200, METNO_BODY)
            .expect("valid poll response");
        assert_eq!(deltas[0].key().as_str(), "locations/zone-a");
    }

    #[test]
    fn non_2xx_and_undecodable_bodies_are_rejected() {
        let codec = metno();

        for status in [0, 199, 300, 404, 429, 503] {
            match codec.decode_poll(&(), status, METNO_BODY) {
                Err(AlgebraError::UnexpectedStatus {
                    status: seen,
                    message,
                }) => {
                    assert_eq!(seen, status);
                    assert!(message.contains(&status.to_string()));
                }
                other => panic!("status {status} must be rejected, got {other:?}"),
            }
        }

        for body in [
            b"".as_slice(),
            b"not json",
            b"[]",
            b"null",
            br#"{"properties":{}}"#,
            br#"{"properties":{"timeseries":[]}}"#,
        ] {
            assert!(
                matches!(
                    codec.decode_poll(&(), 200, body),
                    Err(AlgebraError::Decode { .. })
                ),
                "{} must not decode",
                String::from_utf8_lossy(body)
            );
        }

        let oversized = vec![b' '; MAX_BODY_BYTES + 1];
        assert!(matches!(
            codec.decode_poll(&(), 200, &oversized),
            Err(AlgebraError::Decode { .. })
        ));
    }

    #[test]
    fn every_command_is_unsupported_because_the_thing_is_read_only() {
        let codec = metno();
        let key = ThingKey::new(DEFAULT_THING_KEY).expect("valid key");

        for command in [
            WeatherCommand::default(),
            WeatherCommand {
                action: Some("refresh".to_string()),
            },
            WeatherCommand {
                action: Some("set_condition".to_string()),
            },
        ] {
            match codec.encode_command(&(), &key, command) {
                Err(AlgebraError::UnsupportedCommand { message }) => {
                    assert!(message.contains("read-only"), "{message}");
                }
                other => panic!("a weather command must be refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_command_payload_with_an_unknown_field_is_not_a_command() {
        assert!(serde_json::from_str::<WeatherCommand>(r#"{"action":"refresh"}"#).is_ok());
        assert!(serde_json::from_str::<WeatherCommand>("{}").is_ok());
        assert!(serde_json::from_str::<WeatherCommand>(r#"{"Action":"refresh"}"#).is_err());
        assert!(serde_json::from_str::<WeatherCommand>(r#"{"action":1}"#).is_err());
    }

    #[test]
    fn provider_configuration_survives_a_round_trip_through_the_codec() {
        let provider = WeatherProvider::Nws {
            forecast_path: "/gridpoints/EXAMPLE/1,1/forecast".to_string(),
        };
        let codec = WeatherCodec::new(provider.clone()).expect("valid configuration");
        assert_eq!(codec.provider(), &provider);
    }
}
