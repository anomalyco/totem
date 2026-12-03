//! Pure Venstar ColorTouch / Explorer local HTTP codec.
//!
//! Venstar thermostats expose a small JSON API on the local network. This module builds the two
//! documents the adapter needs and parses the replies:
//!
//! - `GET /query/info` returns the current mode, fan, setpoints, ambient temperature and
//!   humidity, away flag and schedule flag.
//! - `POST /control` accepts a partial document with the same mode, fan and setpoint fields.
//!
//! The public API is documented by Venstar's local-API reference:
//! <https://github.com/venstar/local-api>. The parser is written from that document and accepts
//! both the Fahrenheit default and the controller's Celsius mode (`tempunits: 1`), normalizing
//! every temperature to Celsius before it reaches the adapter core.
//!
//! # Purity
//!
//! Every function is a value-to-value transformation. The HTTP transport, the host header, the
//! socket and the clock belong to the shell in [`crate::adapter`].

use std::fmt;

use serde_json::Value;

/// Path of the information query.
pub const INFO_PATH: &str = "/query/info";

/// Path of the control command.
pub const CONTROL_PATH: &str = "/control";

/// Lowest setpoint this adapter accepts, in Celsius.
pub const MIN_SETPOINT_CELSIUS: f64 = 5.0;

/// Highest setpoint this adapter accepts, in Celsius.
pub const MAX_SETPOINT_CELSIUS: f64 = 40.0;

/// The controller's current operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VenstarMode {
    /// Off.
    Off,
    /// Heating.
    Heat,
    /// Cooling.
    Cool,
    /// Automatic changeover.
    Auto,
}

impl VenstarMode {
    /// The mode number the API uses.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Heat => 1,
            Self::Cool => 2,
            Self::Auto => 3,
        }
    }

    /// Parses a mode number.
    ///
    /// # Errors
    ///
    /// [`VenstarError::UnsupportedMode`] for anything outside `0..=3`.
    pub fn from_code(code: i64) -> Result<Self, VenstarError> {
        match code {
            0 => Ok(Self::Off),
            1 => Ok(Self::Heat),
            2 => Ok(Self::Cool),
            3 => Ok(Self::Auto),
            other => Err(VenstarError::UnsupportedMode(other)),
        }
    }
}

/// The unit the controller reports and accepts temperatures in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VenstarUnit {
    /// Fahrenheit, the controller's factory default.
    #[default]
    Fahrenheit,
    /// Celsius.
    Celsius,
}

/// A status document from `GET /query/info`, normalized to Celsius.
#[derive(Debug, Clone, PartialEq)]
pub struct VenstarInfo {
    /// Operating mode.
    pub mode: VenstarMode,
    /// Fan is continuously on rather than automatic.
    pub fan_on: bool,
    /// Heating setpoint in Celsius.
    pub heat_setpoint_celsius: f64,
    /// Cooling setpoint in Celsius.
    pub cool_setpoint_celsius: f64,
    /// Ambient temperature in Celsius, when reported and plausible.
    pub ambient_celsius: Option<f64>,
    /// Relative humidity in percent, when reported and plausible.
    pub humidity_percent: Option<f64>,
    /// Away mode.
    pub away: bool,
    /// Schedule enabled.
    pub schedule: bool,
    /// The unit the controller answered in.
    pub unit: VenstarUnit,
}

impl VenstarInfo {
    /// The single setpoint that best represents the mode in `thermostat@1`.
    ///
    /// Heating and cooling use their own setpoint; automatic changeover uses the cooling
    /// setpoint because `thermostat@1` has one target and the cooling bound is the safer value to
    /// publish for a caller that will act on it; off keeps the heating setpoint as the last
    /// meaningful target.
    #[must_use]
    pub fn target_celsius(&self) -> f64 {
        match self.mode {
            VenstarMode::Heat | VenstarMode::Off => self.heat_setpoint_celsius,
            VenstarMode::Cool | VenstarMode::Auto => self.cool_setpoint_celsius,
        }
    }
}

/// A control document to POST to `/control`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VenstarCommand {
    /// Requested mode.
    pub mode: VenstarMode,
    /// Heating setpoint in Celsius.
    pub heat_setpoint_celsius: f64,
    /// Cooling setpoint in Celsius.
    pub cool_setpoint_celsius: f64,
    /// Whether the fan should run continuously.
    pub fan_on: bool,
    /// Away mode.
    pub away: bool,
    /// Schedule enabled.
    pub schedule: bool,
}

/// What a `POST /control` reply contained.
#[derive(Debug, Clone, PartialEq)]
pub enum VenstarControlReply {
    /// The controller accepted the command without echoing state.
    Accepted,
    /// The controller answered with a full status document.
    Info(VenstarInfo),
}

/// Everything that can go wrong parsing or building a Venstar document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VenstarError {
    /// The body was not a JSON object.
    MalformedJson,
    /// A required field was absent or the wrong type.
    MissingField(&'static str),
    /// The mode number was outside `0..=3`.
    UnsupportedMode(i64),
    /// A setpoint or ambient temperature was not finite or outside its accepted range.
    InvalidTemperature,
    /// A humidity value was outside `0..=100`.
    InvalidHumidity,
    /// The controller refused the command.
    DeviceRejected,
}

impl fmt::Display for VenstarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedJson => f.write_str("Venstar reply is not a JSON object"),
            Self::MissingField(field) => write!(f, "Venstar reply is missing the {field} field"),
            Self::UnsupportedMode(code) => write!(f, "unsupported Venstar mode {code}"),
            Self::InvalidTemperature => f.write_str("Venstar temperature is not plausible"),
            Self::InvalidHumidity => f.write_str("Venstar humidity is not plausible"),
            Self::DeviceRejected => f.write_str("Venstar controller refused the command"),
        }
    }
}

impl std::error::Error for VenstarError {}

/// Converts Fahrenheit to Celsius.
#[must_use]
pub fn fahrenheit_to_celsius(fahrenheit: f64) -> f64 {
    (fahrenheit - 32.0) * 5.0 / 9.0
}

/// Converts Celsius to Fahrenheit.
#[must_use]
pub fn celsius_to_fahrenheit(celsius: f64) -> f64 {
    celsius * 9.0 / 5.0 + 32.0
}

fn number(value: &Value, key: &str) -> Option<f64> {
    let field = value.get(key)?;
    field
        .as_f64()
        .or_else(|| field.as_i64().map(|integer| integer as f64))
        .or_else(|| field.as_str().and_then(|text| text.trim().parse().ok()))
}

fn flag(value: &Value, key: &str) -> bool {
    value
        .get(key)
        .map(|field| {
            field
                .as_bool()
                .unwrap_or_else(|| field.as_f64().is_some_and(|number| number != 0.0))
        })
        .unwrap_or(false)
}

fn unit_of(value: &Value) -> VenstarUnit {
    match value.get("tempunits") {
        Some(field) => {
            if field.as_f64().is_some_and(|number| number == 1.0)
                || field
                    .as_str()
                    .is_some_and(|text| text.eq_ignore_ascii_case("C"))
            {
                VenstarUnit::Celsius
            } else {
                VenstarUnit::Fahrenheit
            }
        }
        None => VenstarUnit::Fahrenheit,
    }
}

fn temperature_in_celsius(raw: f64, unit: VenstarUnit) -> Option<f64> {
    let value = match unit {
        VenstarUnit::Fahrenheit => fahrenheit_to_celsius(raw),
        VenstarUnit::Celsius => raw,
    };
    (value.is_finite() && (-40.0..=80.0).contains(&value)).then_some(value)
}

fn setpoint_in_celsius(raw: f64, unit: VenstarUnit) -> Result<f64, VenstarError> {
    let value = match unit {
        VenstarUnit::Fahrenheit => fahrenheit_to_celsius(raw),
        VenstarUnit::Celsius => raw,
    };
    if value.is_finite() && (MIN_SETPOINT_CELSIUS..=MAX_SETPOINT_CELSIUS).contains(&value) {
        Ok(value)
    } else {
        Err(VenstarError::InvalidTemperature)
    }
}

/// Parses a `GET /query/info` body.
///
/// # Errors
///
/// [`VenstarError`] for a body that is not an object, a missing or unsupported mode, or an
/// implausible setpoint.
pub fn parse_info(body: &[u8]) -> Result<VenstarInfo, VenstarError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| VenstarError::MalformedJson)?;
    if !value.is_object() {
        return Err(VenstarError::MalformedJson);
    }
    let mode_number = number(&value, "mode").ok_or(VenstarError::MissingField("mode"))?;
    let mode = VenstarMode::from_code(mode_number as i64)?;
    let unit = unit_of(&value);

    let heat =
        number(&value, "heat_setpoint").ok_or(VenstarError::MissingField("heat_setpoint"))?;
    let cool =
        number(&value, "cool_setpoint").ok_or(VenstarError::MissingField("cool_setpoint"))?;
    let heat_setpoint_celsius = setpoint_in_celsius(heat, unit)?;
    let cool_setpoint_celsius = setpoint_in_celsius(cool, unit)?;

    let ambient_celsius = number(&value, "temp").and_then(|raw| temperature_in_celsius(raw, unit));
    let humidity_percent = number(&value, "humidity")
        .and_then(|raw| (raw.is_finite() && (0.0..=100.0).contains(&raw)).then_some(raw));

    Ok(VenstarInfo {
        mode,
        fan_on: flag(&value, "fan"),
        heat_setpoint_celsius,
        cool_setpoint_celsius,
        ambient_celsius,
        humidity_percent,
        away: flag(&value, "away"),
        schedule: flag(&value, "schedule"),
        unit,
    })
}

/// Parses a `POST /control` reply.
///
/// # Errors
///
/// [`VenstarError::DeviceRejected`] when the controller answered `success: false`, or a parse
/// error when the reply is neither a success document nor a status document.
pub fn parse_control_reply(body: &[u8]) -> Result<VenstarControlReply, VenstarError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| VenstarError::MalformedJson)?;
    if let Some(success) = value.get("success").and_then(Value::as_bool) {
        return if success {
            Ok(VenstarControlReply::Accepted)
        } else {
            Err(VenstarError::DeviceRejected)
        };
    }
    if value.get("mode").is_some() {
        return parse_info(body).map(VenstarControlReply::Info);
    }
    Err(VenstarError::MalformedJson)
}

fn round_half(value: f64) -> f64 {
    (value * 2.0).round() / 2.0
}

fn setpoint_out(value_celsius: f64, unit: VenstarUnit) -> Result<f64, VenstarError> {
    if !value_celsius.is_finite()
        || !(MIN_SETPOINT_CELSIUS..=MAX_SETPOINT_CELSIUS).contains(&value_celsius)
    {
        return Err(VenstarError::InvalidTemperature);
    }
    let raw = match unit {
        VenstarUnit::Fahrenheit => celsius_to_fahrenheit(value_celsius),
        VenstarUnit::Celsius => value_celsius,
    };
    Ok(round_half(raw))
}

/// Builds the JSON body of a `POST /control` request.
///
/// # Errors
///
/// [`VenstarError::InvalidTemperature`] when a setpoint is not finite or outside
/// `5.0..=40.0 °C`.
pub fn control_body(command: &VenstarCommand, unit: VenstarUnit) -> Result<String, VenstarError> {
    let body = serde_json::json!({
        "mode": command.mode.code(),
        "fan": u8::from(command.fan_on),
        "heat_setpoint": setpoint_out(command.heat_setpoint_celsius, unit)?,
        "cool_setpoint": setpoint_out(command.cool_setpoint_celsius, unit)?,
        "away": u8::from(command.away),
        "schedule": u8::from(command.schedule)
    });
    Ok(body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_fahrenheit_document() {
        let body = br#"{
            "mode": 1, "fan": 0, "heat_setpoint": 70, "cool_setpoint": 78,
            "temp": 72, "humidity": 40, "away": 0, "schedule": 1, "tempunits": 0
        }"#;
        let info = parse_info(body).unwrap();
        assert_eq!(info.mode, VenstarMode::Heat);
        assert!(!info.fan_on);
        assert!((info.heat_setpoint_celsius - 21.11).abs() < 0.01);
        assert!((info.cool_setpoint_celsius - 25.56).abs() < 0.01);
        assert!((info.ambient_celsius.unwrap() - 22.22).abs() < 0.01);
        assert_eq!(info.humidity_percent, Some(40.0));
        assert!(info.schedule);
        assert_eq!(info.unit, VenstarUnit::Fahrenheit);
        assert!((info.target_celsius() - info.heat_setpoint_celsius).abs() < f64::EPSILON);
    }

    #[test]
    fn parses_a_celsius_document() {
        let body = br#"{
            "mode": 2, "fan": 1, "heat_setpoint": 20, "cool_setpoint": 24,
            "temp": 23.5, "humidity": 51, "away": 1, "schedule": 0, "tempunits": 1
        }"#;
        let info = parse_info(body).unwrap();
        assert_eq!(info.mode, VenstarMode::Cool);
        assert!(info.fan_on);
        assert_eq!(info.heat_setpoint_celsius, 20.0);
        assert_eq!(info.cool_setpoint_celsius, 24.0);
        assert_eq!(info.ambient_celsius, Some(23.5));
        assert_eq!(info.humidity_percent, Some(51.0));
        assert!(info.away);
        assert_eq!(info.unit, VenstarUnit::Celsius);
        assert_eq!(info.target_celsius(), 24.0);
    }

    #[test]
    fn impossible_documents_are_refused() {
        assert_eq!(parse_info(b"not json"), Err(VenstarError::MalformedJson));
        assert_eq!(
            parse_info(br#"{"mode":9,"heat_setpoint":20,"cool_setpoint":24}"#),
            Err(VenstarError::UnsupportedMode(9))
        );
        assert_eq!(
            parse_info(br#"{"heat_setpoint":20,"cool_setpoint":24}"#),
            Err(VenstarError::MissingField("mode"))
        );
        assert_eq!(
            parse_info(br#"{"mode":1,"heat_setpoint":-400,"cool_setpoint":24,"tempunits":1}"#),
            Err(VenstarError::InvalidTemperature)
        );
    }

    #[test]
    fn control_body_is_in_the_reported_unit() {
        let command = VenstarCommand {
            mode: VenstarMode::Heat,
            heat_setpoint_celsius: 21.0,
            cool_setpoint_celsius: 25.0,
            fan_on: false,
            away: false,
            schedule: true,
        };
        let fahrenheit = control_body(&command, VenstarUnit::Fahrenheit).unwrap();
        assert!(
            fahrenheit.contains(r#""heat_setpoint":70.0"#),
            "{fahrenheit}"
        );
        assert!(
            fahrenheit.contains(r#""cool_setpoint":77.0"#),
            "{fahrenheit}"
        );

        let celsius = control_body(&command, VenstarUnit::Celsius).unwrap();
        assert!(celsius.contains(r#""heat_setpoint":21.0"#), "{celsius}");
        assert!(celsius.contains(r#""mode":1"#), "{celsius}");
        assert!(celsius.contains(r#""schedule":1"#), "{celsius}");
    }

    #[test]
    fn control_replies_distinguish_success_info_and_refusal() {
        assert_eq!(
            parse_control_reply(br#"{"success":true}"#),
            Ok(VenstarControlReply::Accepted)
        );
        assert_eq!(
            parse_control_reply(br#"{"success":false}"#),
            Err(VenstarError::DeviceRejected)
        );
        let info = parse_control_reply(
            br#"{"mode":0,"fan":0,"heat_setpoint":20,"cool_setpoint":24,"tempunits":1}"#,
        )
        .unwrap();
        assert!(matches!(info, VenstarControlReply::Info(_)));
    }

    #[test]
    fn temperature_conversions_round_trip() {
        for value in [-40.0, 0.0, 21.5, 37.0] {
            let round_trip = fahrenheit_to_celsius(celsius_to_fahrenheit(value));
            assert!((round_trip - value).abs() < 1e-9);
        }
    }
}
