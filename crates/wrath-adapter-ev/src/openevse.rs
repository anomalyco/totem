//! Pure OpenEVSE codec: the local HTTP JSON surface of an OpenEVSE WiFi gateway.
//!
//! An OpenEVSE unit with the WiFi gateway firmware serves a small JSON API on its own address:
//!
//! | Endpoint | Method | What this adapter uses it for |
//! | --- | --- | --- |
//! | `/status` | `GET` | the poll: controller state, measured current, limits, session and total energy |
//! | `/override` | `POST` | enable or pause charging (`{"state":"active"}` / `{"state":"disabled"}`) |
//! | `/override` | `DELETE` | release a manual override |
//! | `/rapi` | `GET` | a RAPI passthrough, used only for the current limit (`$SC <amps>`) |
//!
//! This module is the whole of that protocol minus the socket: [`parse_status`] turns a `/status`
//! body into a typed value, and the `*_request` functions build the exact bytes to write. No
//! device-supplied string ever reaches a request: targets are assembled from literals plus
//! integers that were validated first.
//!
//! # Units, and why two of them are ambiguous
//!
//! The firmware's own status model documents `amp` as **milliamperes**, `voltage` in volts,
//! `pilot` and `max_current` in amperes, `session_energy` in **watt-hours**, `total_energy` in
//! **kilowatt-hours**, and `power` in watts. Older builds reported session energy as `wattsec`
//! (watt-seconds) or `wh`, and total energy as `watthour`; all three spellings are accepted, in
//! their documented units, so a firmware change does not silently move a decimal point.
//!
//! # What is verified and what is inferred
//!
//! Verified against the firmware's published API description and status model (see Sources): the
//! endpoint paths, the request bodies, the RAPI `$SC` / `$FE` / `$FD` / `$FS` commands and their
//! `$OK` / `$NK` replies, the unit of every field read here, and the controller state numbers.
//!
//! Inferred: that a unit with a web password set answers `401` to an unauthenticated request. The
//! API description states authentication is enforced when a password is configured; the shell
//! treats any `401` as "credentials are required" and says so in the rejection it returns.
//!
//! # Sources
//!
//! - OpenEVSE WiFi API description (`api.yml`):
//!   <https://github.com/OpenEVSE/openevse_esp32_firmware/blob/master/api.yml>
//! - The status model, including every unit quoted above (`models/Status.yaml`):
//!   <https://github.com/OpenEVSE/openevse_esp32_firmware/blob/master/models/Status.yaml>
//! - The override body model (`models/Properties.yaml`):
//!   <https://github.com/OpenEVSE/openevse_esp32_firmware/blob/master/models/Properties.yaml>
//! - RAPI over HTTP, including the `$SC` / `$FS` / `$FE` examples:
//!   <https://github.com/OpenEVSE/openevse_esp32_firmware/blob/master/docs/rapi.md>
//! - The controller state numbers (0 starting, 1 not connected, 2 connected, 3 charging, 4–11
//!   faults, 254 sleeping, 255 disabled):
//!   <https://github.com/OpenEVSE/openevse_esp32_firmware/blob/master/docs/Developers_Guide_MQTT.md>

use std::fmt;

use serde_json::Value;

use crate::http::HttpRequest;

/// Path of the status endpoint.
pub const STATUS_PATH: &str = "/status";

/// Path of the manual-override endpoint.
pub const OVERRIDE_PATH: &str = "/override";

/// Path of the RAPI passthrough endpoint.
pub const RAPI_PATH: &str = "/rapi";

/// Header a state-changing RAPI `GET` must carry.
pub const RAPI_GUARD_HEADER: (&str, &str) = ("X-Requested-With", "OpenEVSE");

/// Largest current accepted from a status document, in amperes.
pub const MAX_AMPS: f64 = 200.0;

/// Largest voltage accepted from a status document, in volts.
pub const MAX_VOLTS: f64 = 1_000.0;

/// Largest power accepted from a status document, in watts.
pub const MAX_WATTS: f64 = 1_000_000.0;

/// Largest energy accepted from a status document, in kilowatt-hours.
pub const MAX_KWH: f64 = 1.0e9;

/// Largest session energy accepted from a status document, in watt-hours.
pub const MAX_SESSION_WH: f64 = 1.0e9;

/// The controller state, as the firmware reports it.
///
/// The numbers are the controller's own: 0 starting, 1 not connected, 2 vehicle connected,
/// 3 charging, 4–11 (and 14) faults, 254 sleeping, 255 disabled. Any other non-zero value is
/// treated as a fault rather than as a healthy state, because an unrecognised state is not
/// evidence that charging is safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EvseState {
    /// `0`: the controller is starting and has not settled.
    #[default]
    Starting,
    /// `1`: no vehicle connected.
    NotConnected,
    /// `2`: a vehicle is connected and ready.
    VehicleConnected,
    /// `3`: charging.
    Charging,
    /// `4`–`253` other than the sleeping value: a fault or an unrecognised state.
    Fault {
        /// The raw state number.
        code: u16,
    },
    /// `254`: sleeping, waiting for a timer.
    Sleeping,
    /// `255`: disabled.
    Disabled,
}

impl EvseState {
    /// Classifies a raw controller state number.
    #[must_use]
    pub fn from_code(code: u16) -> Self {
        match code {
            0 => Self::Starting,
            1 => Self::NotConnected,
            2 => Self::VehicleConnected,
            3 => Self::Charging,
            254 => Self::Sleeping,
            255 => Self::Disabled,
            other => Self::Fault { code: other },
        }
    }

    /// The raw state number.
    #[must_use]
    pub fn code(self) -> u16 {
        match self {
            Self::Starting => 0,
            Self::NotConnected => 1,
            Self::VehicleConnected => 2,
            Self::Charging => 3,
            Self::Fault { code } => code,
            Self::Sleeping => 254,
            Self::Disabled => 255,
        }
    }

    /// Returns `true` for a fault or an unrecognised state.
    #[must_use]
    pub fn is_fault(self) -> bool {
        matches!(self, Self::Fault { .. })
    }

    /// A stable, human-readable label for the state.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::NotConnected => "not_connected",
            Self::VehicleConnected => "connected",
            Self::Charging => "charging",
            Self::Sleeping => "sleeping",
            Self::Disabled => "disabled",
            Self::Fault { code } => match code {
                4 => "vent_required",
                5 => "diode_check_failed",
                6 => "gfci_fault",
                7 => "no_ground",
                8 => "stuck_relay",
                9 => "gfci_self_test_failed",
                10 => "over_temperature",
                11 => "over_current",
                14 => "relay_closure_fault",
                _ => "unrecognized_state",
            },
        }
    }
}

/// Everything that can go wrong decoding an OpenEVSE document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenEvseError {
    /// The body was not valid JSON.
    NotJson,
    /// The body was not a JSON object.
    NotObject,
    /// A required field was absent.
    MissingField {
        /// The field name.
        field: &'static str,
    },
    /// A field had the wrong JSON type.
    WrongType {
        /// The field name.
        field: &'static str,
    },
    /// A field was outside its plausible range.
    OutOfRange {
        /// The field name.
        field: &'static str,
    },
}

impl fmt::Display for OpenEvseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson => f.write_str("body is not valid JSON"),
            Self::NotObject => f.write_str("body is not a JSON object"),
            Self::MissingField { field } => write!(f, "required field {field} is absent"),
            Self::WrongType { field } => write!(f, "field {field} has the wrong type"),
            Self::OutOfRange { field } => write!(f, "field {field} is out of range"),
        }
    }
}

impl std::error::Error for OpenEvseError {}

/// One decoded `/status` document.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OpenEvseStatus {
    /// The controller state.
    pub state: EvseState,
    /// The firmware's own text for the state, when it sends one.
    pub state_text: Option<String>,
    /// Whether a vehicle is connected, when reported.
    pub vehicle_connected: Option<bool>,
    /// Measured charge current in amperes (`amp`, reported in milliamperes).
    pub charge_current_amps: Option<f64>,
    /// The pilot current in amperes.
    pub pilot_amps: Option<u32>,
    /// The active maximum current in amperes.
    pub max_current_amps: Option<u32>,
    /// The divert charge rate in amperes, when a divert module is running.
    pub charge_rate_amps: Option<u32>,
    /// Measured voltage in volts, when the unit reports one.
    pub voltage: Option<f64>,
    /// Instantaneous power in watts, when the unit reports one.
    pub power_watts: Option<f64>,
    /// Energy delivered in the current session, in kilowatt-hours.
    pub session_kwh: Option<f64>,
    /// Lifetime energy, in kilowatt-hours.
    pub total_kwh: Option<f64>,
    /// Duration of the current session, in seconds.
    pub elapsed_s: Option<f64>,
    /// Whether a manual override is active.
    pub manual_override: Option<bool>,
    /// The PV divert mode (`1` normal, `2` eco).
    pub divert_mode: Option<u32>,
}

fn number(document: &Value, name: &'static str) -> Result<Option<f64>, OpenEvseError> {
    match document.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(raw)) => {
            let value = raw
                .as_f64()
                .ok_or(OpenEvseError::WrongType { field: name })?;
            if !value.is_finite() {
                return Err(OpenEvseError::OutOfRange { field: name });
            }
            Ok(Some(value))
        }
        Some(Value::Bool(false)) => Ok(None),
        Some(_) => Err(OpenEvseError::WrongType { field: name }),
    }
}

fn bounded(value: Option<f64>, name: &'static str, max: f64) -> Result<Option<f64>, OpenEvseError> {
    match value {
        None => Ok(None),
        Some(number) => {
            if !(0.0..=max).contains(&number) {
                return Err(OpenEvseError::OutOfRange { field: name });
            }
            Ok(Some(number))
        }
    }
}

fn whole_amps(value: Option<f64>, name: &'static str) -> Result<Option<u32>, OpenEvseError> {
    match bounded(value, name, MAX_AMPS)? {
        None => Ok(None),
        Some(number) => Ok(Some(number.round() as u32)),
    }
}

fn flag(document: &Value, name: &'static str) -> Result<Option<bool>, OpenEvseError> {
    match number(document, name)? {
        None => Ok(None),
        Some(number) => Ok(Some(number != 0.0)),
    }
}

fn text(document: &Value, name: &'static str, max: usize) -> Option<String> {
    let raw = document.get(name)?.as_str()?;
    let cleaned: String = raw
        .chars()
        .filter(|character| !character.is_control())
        .take(max)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Parses a `/status` body.
///
/// # Errors
///
/// [`OpenEvseError::NotJson`], [`OpenEvseError::NotObject`],
/// [`OpenEvseError::MissingField`], [`OpenEvseError::WrongType`] or
/// [`OpenEvseError::OutOfRange`].
pub fn parse_status(body: &[u8]) -> Result<OpenEvseStatus, OpenEvseError> {
    let document: Value = serde_json::from_slice(body).map_err(|_| OpenEvseError::NotJson)?;
    if !document.is_object() {
        return Err(OpenEvseError::NotObject);
    }

    let raw_state =
        number(&document, "state")?.ok_or(OpenEvseError::MissingField { field: "state" })?;
    if !(0.0..=65_535.0).contains(&raw_state) {
        return Err(OpenEvseError::OutOfRange { field: "state" });
    }

    let session_kwh = match (
        bounded(
            number(&document, "session_energy")?,
            "session_energy",
            MAX_SESSION_WH,
        )?,
        bounded(
            number(&document, "wattsec")?,
            "wattsec",
            MAX_SESSION_WH * 3_600.0,
        )?,
        bounded(number(&document, "wh")?, "wh", MAX_SESSION_WH)?,
    ) {
        (Some(watt_hours), _, _) => Some(watt_hours / 1_000.0),
        (None, Some(watt_seconds), _) => Some(watt_seconds / 3_600_000.0),
        (None, None, Some(watt_hours)) => Some(watt_hours / 1_000.0),
        (None, None, None) => None,
    };

    let total_kwh = match (
        bounded(number(&document, "total_energy")?, "total_energy", MAX_KWH)?,
        bounded(number(&document, "watthour")?, "watthour", MAX_SESSION_WH)?,
    ) {
        (Some(kwh), _) => Some(kwh),
        (None, Some(watt_hours)) => Some(watt_hours / 1_000.0),
        (None, None) => None,
    };

    let vehicle_connected = match flag(&document, "vehicle")? {
        Some(value) => Some(value),
        None => flag(&document, "ev_connected")?,
    };

    Ok(OpenEvseStatus {
        state: EvseState::from_code(raw_state.round() as u16),
        state_text: text(&document, "status", 32),
        vehicle_connected,
        charge_current_amps: bounded(
            number(&document, "amp")?.map(|milliamps| milliamps / 1_000.0),
            "amp",
            MAX_AMPS,
        )?,
        pilot_amps: whole_amps(number(&document, "pilot")?, "pilot")?,
        max_current_amps: whole_amps(number(&document, "max_current")?, "max_current")?,
        charge_rate_amps: whole_amps(number(&document, "charge_rate")?, "charge_rate")?,
        voltage: bounded(number(&document, "voltage")?, "voltage", MAX_VOLTS)?,
        power_watts: bounded(number(&document, "power")?, "power", MAX_WATTS)?,
        session_kwh: bounded(session_kwh, "session_energy", MAX_KWH)?,
        total_kwh,
        elapsed_s: bounded(number(&document, "elapsed")?, "elapsed", 1.0e9)?,
        manual_override: flag(&document, "manual_override")?,
        divert_mode: number(&document, "divertmode")?.map(|value| value.round() as u32),
    })
}

/// The state an override asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideState {
    /// Force charging on.
    Active,
    /// Force charging off.
    Disabled,
    /// Sleep: allow a plug-in but no charge.
    Sleeping,
}

impl OverrideState {
    /// The wire spelling of this state.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Sleeping => "sleeping",
        }
    }
}

/// The RAPI commands this adapter is willing to send.
///
/// RAPI can change anything on the controller, so the set is closed: a command is one of these
/// values, never a string that came from a device, a flow or a configuration file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RapiCommand {
    /// `$SC <amps>`: set the charge current.
    SetCurrent(u32),
    /// `$FE`: force enable.
    Enable,
    /// `$FD`: force disable.
    Disable,
    /// `$FS`: force sleep.
    Sleep,
    /// `$GC`: read the current capacity.
    GetCurrent,
}

impl RapiCommand {
    /// The RAPI command text, before query encoding.
    #[must_use]
    pub fn as_rapi(self) -> String {
        match self {
            Self::SetCurrent(amps) => format!("$SC {amps}"),
            Self::Enable => "$FE".to_string(),
            Self::Disable => "$FD".to_string(),
            Self::Sleep => "$FS".to_string(),
            Self::GetCurrent => "$GC".to_string(),
        }
    }
}

/// Percent-encodes the few bytes a RAPI command needs, from a closed alphabet.
///
/// `$` becomes `%24` and a space becomes `+`, which is the form the firmware's own documentation
/// uses (`/r?rapi=%24SC+13`).
fn encode_rapi(command: &str) -> String {
    let mut out = String::with_capacity(command.len() + 4);
    for byte in command.bytes() {
        match byte {
            b'$' => out.push_str("%24"),
            b' ' => out.push('+'),
            other if other.is_ascii_alphanumeric() => out.push(char::from(other)),
            _ => out.push_str("%20"),
        }
    }
    out
}

/// The `GET /status` request.
#[must_use]
pub fn status_request() -> HttpRequest {
    HttpRequest {
        method: "GET",
        target: STATUS_PATH.to_string(),
        headers: vec![("Accept".to_string(), "application/json".to_string())],
        body: Vec::new(),
    }
}

/// The `POST /override` request.
///
/// `charge_current` is only written when the caller wants to pin a current; leaving it out keeps
/// the unit's own limit in force.
#[must_use]
pub fn override_request(
    state: OverrideState,
    charge_current: Option<u32>,
    auto_release: bool,
) -> HttpRequest {
    let mut body = serde_json::json!({
        "state": state.as_str(),
        "auto_release": auto_release,
    });
    if let Some(amps) = charge_current {
        body["charge_current"] = serde_json::json!(amps);
    }
    HttpRequest {
        method: "POST",
        target: OVERRIDE_PATH.to_string(),
        headers: vec![("Accept".to_string(), "application/json".to_string())],
        body: body.to_string().into_bytes(),
    }
}

/// The `DELETE /override` request, which releases a manual override.
#[must_use]
pub fn clear_override_request() -> HttpRequest {
    HttpRequest {
        method: "DELETE",
        target: OVERRIDE_PATH.to_string(),
        headers: vec![("Accept".to_string(), "application/json".to_string())],
        body: Vec::new(),
    }
}

/// The `GET /rapi` request for one command.
///
/// The firmware requires `X-Requested-With: OpenEVSE` on a state-changing RAPI `GET`, so it is
/// always sent.
#[must_use]
pub fn rapi_request(command: RapiCommand) -> HttpRequest {
    HttpRequest {
        method: "GET",
        target: format!(
            "{RAPI_PATH}?rapi={}&json=1",
            encode_rapi(&command.as_rapi())
        ),
        headers: vec![
            (
                RAPI_GUARD_HEADER.0.to_string(),
                RAPI_GUARD_HEADER.1.to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        body: Vec::new(),
    }
}

/// How a RAPI command was answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RapiOutcome {
    /// The controller answered `$OK`.
    Ok,
    /// The controller answered `$NK`.
    NotAcknowledged,
    /// The firmware refused to forward the command.
    Blocked {
        /// The firmware's reason, sanitized for display only.
        reason: String,
    },
    /// The reply carried something this adapter does not recognise.
    Unknown,
}

/// Parses a `/rapi` reply body.
///
/// # Errors
///
/// [`OpenEvseError::NotJson`], [`OpenEvseError::NotObject`] or [`OpenEvseError::MissingField`].
pub fn parse_rapi_reply(body: &[u8]) -> Result<RapiOutcome, OpenEvseError> {
    let document: Value = serde_json::from_slice(body).map_err(|_| OpenEvseError::NotJson)?;
    if !document.is_object() {
        return Err(OpenEvseError::NotObject);
    }
    if let Some(reason) = text(&document, "error", 64) {
        return Ok(RapiOutcome::Blocked { reason });
    }
    let ret = document
        .get("ret")
        .and_then(Value::as_str)
        .ok_or(OpenEvseError::MissingField { field: "ret" })?;
    if ret.starts_with("$OK") {
        Ok(RapiOutcome::Ok)
    } else if ret.starts_with("$NK") {
        Ok(RapiOutcome::NotAcknowledged)
    } else {
        Ok(RapiOutcome::Unknown)
    }
}

/// Reads the `msg` of an override reply, sanitized for display only.
///
/// # Errors
///
/// [`OpenEvseError::NotJson`] or [`OpenEvseError::NotObject`].
pub fn parse_message(body: &[u8]) -> Result<Option<String>, OpenEvseError> {
    let document: Value = serde_json::from_slice(body).map_err(|_| OpenEvseError::NotJson)?;
    if !document.is_object() {
        return Err(OpenEvseError::NotObject);
    }
    Ok(text(&document, "msg", 64))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = r#"{
        "mode":"STA","state":3,"status":"active","vehicle":1,"amp":16000,"voltage":230.4,
        "pilot":32,"max_current":32,"charge_rate":16,"session_energy":25034,"total_energy":998,
        "elapsed":3473,"manual_override":1,"divertmode":2,"power":3686
    }"#;

    #[test]
    fn parses_a_charging_status_in_documented_units() {
        let status = parse_status(STATUS.as_bytes()).unwrap();
        assert_eq!(status.state, EvseState::Charging);
        assert_eq!(status.state_text.as_deref(), Some("active"));
        assert_eq!(status.vehicle_connected, Some(true));
        assert_eq!(status.charge_current_amps, Some(16.0));
        assert_eq!(status.voltage, Some(230.4));
        assert_eq!(status.pilot_amps, Some(32));
        assert_eq!(status.max_current_amps, Some(32));
        assert_eq!(status.charge_rate_amps, Some(16));
        assert_eq!(status.session_kwh, Some(25.034));
        assert_eq!(status.total_kwh, Some(998.0));
        assert_eq!(status.power_watts, Some(3686.0));
        assert_eq!(status.manual_override, Some(true));
        assert_eq!(status.divert_mode, Some(2));
    }

    #[test]
    fn accepts_the_older_energy_spellings() {
        let legacy = r#"{"state":3,"wattsec":3600000,"watthour":2500}"#;
        let status = parse_status(legacy.as_bytes()).unwrap();
        assert_eq!(status.session_kwh, Some(1.0));
        assert_eq!(status.total_kwh, Some(2.5));

        let wh_only = r#"{"state":3,"wh":1500}"#;
        let status = parse_status(wh_only.as_bytes()).unwrap();
        assert_eq!(status.session_kwh, Some(1.5));
        assert_eq!(status.total_kwh, None);
    }

    #[test]
    fn a_missing_state_is_an_error_but_missing_telemetry_is_absent() {
        assert_eq!(
            parse_status(br#"{"amp":1000}"#),
            Err(OpenEvseError::MissingField { field: "state" })
        );
        let sparse = parse_status(br#"{"state":1}"#).unwrap();
        assert_eq!(sparse.state, EvseState::NotConnected);
        assert_eq!(sparse.charge_current_amps, None);
        assert_eq!(sparse.session_kwh, None);
        assert_eq!(sparse.vehicle_connected, None);
    }

    #[test]
    fn rejects_malformed_and_out_of_range_documents() {
        assert_eq!(parse_status(b"nope"), Err(OpenEvseError::NotJson));
        assert_eq!(parse_status(b"[1,2]"), Err(OpenEvseError::NotObject));
        assert_eq!(
            parse_status(br#"{"state":"charging"}"#),
            Err(OpenEvseError::WrongType { field: "state" })
        );
        assert_eq!(
            parse_status(br#"{"state":3,"amp":999999999}"#),
            Err(OpenEvseError::OutOfRange { field: "amp" })
        );
        assert_eq!(
            parse_status(br#"{"state":3,"voltage":5000}"#),
            Err(OpenEvseError::OutOfRange { field: "voltage" })
        );
        assert_eq!(
            parse_status(br#"{"state":70000}"#),
            Err(OpenEvseError::OutOfRange { field: "state" })
        );
    }

    #[test]
    fn classifies_every_documented_state_number() {
        assert_eq!(EvseState::from_code(0), EvseState::Starting);
        assert_eq!(EvseState::from_code(1), EvseState::NotConnected);
        assert_eq!(EvseState::from_code(2), EvseState::VehicleConnected);
        assert_eq!(EvseState::from_code(3), EvseState::Charging);
        assert_eq!(EvseState::from_code(254), EvseState::Sleeping);
        assert_eq!(EvseState::from_code(255), EvseState::Disabled);
        for code in 4u16..=11 {
            assert!(EvseState::from_code(code).is_fault(), "state {code}");
        }
        assert_eq!(EvseState::from_code(6).label(), "gfci_fault");
        assert_eq!(EvseState::from_code(200).label(), "unrecognized_state");
        assert!(EvseState::from_code(200).is_fault());
        assert_eq!(EvseState::from_code(3).code(), 3);
        assert_eq!(EvseState::from_code(11).code(), 11);
    }

    #[test]
    fn builds_a_status_request() {
        let request = status_request();
        assert_eq!(request.method, "GET");
        assert_eq!(request.target, "/status");
        assert!(request.body.is_empty());
    }

    #[test]
    fn builds_override_requests_from_literals_and_numbers() {
        let active = override_request(OverrideState::Active, None, true);
        assert_eq!(active.method, "POST");
        assert_eq!(active.target, "/override");
        let body: Value = serde_json::from_slice(&active.body).unwrap();
        assert_eq!(body["state"], serde_json::json!("active"));
        assert_eq!(body["auto_release"], serde_json::json!(true));
        assert!(body.get("charge_current").is_none());

        let limited = override_request(OverrideState::Disabled, Some(16), false);
        let body: Value = serde_json::from_slice(&limited.body).unwrap();
        assert_eq!(body["state"], serde_json::json!("disabled"));
        assert_eq!(body["charge_current"], serde_json::json!(16));

        let clear = clear_override_request();
        assert_eq!(clear.method, "DELETE");
        assert!(clear.body.is_empty());
    }

    #[test]
    fn builds_rapi_requests_with_the_guard_header() {
        let set = rapi_request(RapiCommand::SetCurrent(16));
        assert_eq!(set.target, "/rapi?rapi=%24SC+16&json=1");
        assert!(set
            .headers
            .iter()
            .any(|(name, value)| name == "X-Requested-With" && value == "OpenEVSE"));

        assert_eq!(
            rapi_request(RapiCommand::Enable).target,
            "/rapi?rapi=%24FE&json=1"
        );
        assert_eq!(
            rapi_request(RapiCommand::Disable).target,
            "/rapi?rapi=%24FD&json=1"
        );
        assert_eq!(
            rapi_request(RapiCommand::Sleep).target,
            "/rapi?rapi=%24FS&json=1"
        );
        assert_eq!(
            rapi_request(RapiCommand::GetCurrent).target,
            "/rapi?rapi=%24GC&json=1"
        );
        assert!(crate::http::is_safe_target(&set.target));
    }

    #[test]
    fn parses_rapi_replies() {
        assert_eq!(
            parse_rapi_reply(br#"{"cmd":"$SC 16","ret":"$OK"}"#).unwrap(),
            RapiOutcome::Ok
        );
        assert_eq!(
            parse_rapi_reply(br#"{"cmd":"$SC 16","ret":"$NK"}"#).unwrap(),
            RapiOutcome::NotAcknowledged
        );
        assert_eq!(
            parse_rapi_reply(br#"{"cmd":"$SC 16","ret":"$OK 32 0001^22"}"#).unwrap(),
            RapiOutcome::Ok
        );
        assert_eq!(
            parse_rapi_reply(br#"{"cmd":"$SC 16","error":"blocked"}"#).unwrap(),
            RapiOutcome::Blocked {
                reason: "blocked".to_string()
            }
        );
        assert_eq!(
            parse_rapi_reply(br#"{"cmd":"$SC 16","ret":"???"}"#).unwrap(),
            RapiOutcome::Unknown
        );
        assert_eq!(
            parse_rapi_reply(br#"{"cmd":"$SC 16"}"#),
            Err(OpenEvseError::MissingField { field: "ret" })
        );
        assert_eq!(parse_rapi_reply(b"nope"), Err(OpenEvseError::NotJson));
    }

    #[test]
    fn reads_an_override_message_without_echoing_arbitrary_text() {
        assert_eq!(
            parse_message(br#"{"msg":"Updated"}"#).unwrap(),
            Some("Updated".to_string())
        );
        assert_eq!(parse_message(br#"{}"#).unwrap(), None);
        assert_eq!(parse_message(b"[1]"), Err(OpenEvseError::NotObject));
    }

    #[test]
    fn a_false_telemetry_field_is_absent_not_zero() {
        // The status model allows `false` for a sensor that is not fitted.
        let status = parse_status(br#"{"state":2,"temp1":false,"voltage":230}"#).unwrap();
        assert_eq!(status.voltage, Some(230.0));
        assert_eq!(status.state, EvseState::VehicleConnected);
    }
}
