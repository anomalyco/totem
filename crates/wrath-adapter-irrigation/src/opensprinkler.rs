//! Pure OpenSprinkler HTTP/JSON protocol surface: endpoint paths, query parameters, the wire
//! request value, and parsers for the five documents this adapter reads.
//!
//! Everything here is a function of its arguments. No socket, no clock, no credential: a recorded
//! controller reply parses to exactly the same value every time, and a request is built from
//! compile-time literals plus parsed numbers, so no device-supplied string ever reaches a path or
//! a query parameter.
//!
//! # The endpoints
//!
//! | Path | Read or write | What this adapter uses it for |
//! | --- | --- | --- |
//! | `/js` | read | per-zone open/closed bits and the zone count |
//! | `/jc` | read | controller variables: rain delay, sensors, per-zone program status |
//! | `/jn` | read | zone names and the zone-disabled bitfields |
//! | `/jo` | read | options: watering level, sensor type, master zone indices |
//! | `/cm` | write | manual zone run (`sid`, `en`, `t`) |
//! | `/cv` | write | stop every zone (`rsn=1`) and rain delay (`rd=hours`) |
//!
//! # Authentication
//!
//! Every call carries the device password as `pw`, and the API reference requires it to be the
//! **lowercase MD5 hash** of the plaintext password
//! (<https://opensprinkler.github.io/OpenSprinkler-Firmware/2.2.1/221_4_api/>, section 0). This
//! module never sees a credential: [`WireRequest::target`] builds the parameter list the codec
//! decided on, and [`WireRequest::target_with_password`] appends an already-hashed digest the
//! shell obtained from the vault. A controller configured to ignore the password (`ipas`) is
//! reached with [`WireRequest::target`] alone.
//!
//! # Return codes
//!
//! Every write answers `{"result": <code>}`, and any endpoint answers the same shape on failure.
//! The documented codes are mapped in [`result_meaning`]; `1` is success and `2` is an
//! unauthorized password.
//!
//! # Sources
//!
//! - OpenSprinkler firmware 2.2.1(4) API reference (all endpoint, field and error-code facts):
//!   <https://opensprinkler.github.io/OpenSprinkler-Firmware/2.2.1/221_4_api/>
//! - Firmware 2.2.1(7) API reference (the newer `hname` / `/jsn` additions this adapter ignores):
//!   <https://opensprinkler.github.io/OpenSprinkler-Firmware/2.2.1/221_7_api/>

use std::fmt;

use serde_json::Value;

use crate::md5;

/// Path of the controller-variables document.
pub const CONTROLLER_PATH: &str = "/jc";

/// Path of the station-names and attributes document.
pub const STATION_NAMES_PATH: &str = "/jn";

/// Path of the station-status document.
pub const STATION_STATUS_PATH: &str = "/js";

/// Path of the options document.
pub const OPTIONS_PATH: &str = "/jo";

/// Path of the manual station run command.
pub const MANUAL_RUN_PATH: &str = "/cm";

/// Path of the change-controller-variables command.
pub const CHANGE_VARIABLES_PATH: &str = "/cv";

/// Query parameter carrying the MD5-hashed device password.
pub const PASSWORD_PARAM: &str = "pw";

/// Largest zone index this adapter will address.
///
/// The API describes zones in 8-station groups (`nbrd` is the number of groups including the main
/// controller). Bounding the index at 47 covers a main controller plus five 8-zone expanders; the
/// exact maximum is firmware- and hardware-dependent, so this is an inferred bound chosen to be
/// generous but finite, and it exists so a hostile or corrupt document can never produce an
/// unbounded key space.
pub const MAX_STATION_INDEX: u32 = 47;

/// Largest number of zones this adapter will project, one more than [`MAX_STATION_INDEX`].
pub const MAX_STATIONS: usize = MAX_STATION_INDEX as usize + 1;

/// Longest run the firmware accepts for one zone, in seconds (18 hours).
pub const MAX_DEVICE_RUN_SECS: u32 = 64_800;

/// Largest rain delay the firmware accepts, in hours.
pub const MAX_DEVICE_RAIN_DELAY_HOURS: u32 = 32_767;

/// Largest watering level the firmware reports, in percent.
pub const MAX_WATER_LEVEL_PCT: u32 = 250;

/// Program id the firmware assigns to a manually started zone.
pub const MANUAL_PROGRAM_ID: u32 = 99;

/// Longest device-supplied text this adapter keeps, in bytes.
pub const MAX_TEXT_BYTES: usize = 64;

/// The documented success code.
pub const RESULT_SUCCESS: i64 = 1;

/// The documented unauthorized code.
pub const RESULT_UNAUTHORIZED: i64 = 2;

/// Why a controller document could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsError {
    /// The body was not JSON, or not a JSON object.
    Malformed {
        /// A static description; never device-supplied text.
        detail: &'static str,
    },
    /// A field this adapter needs was absent or of the wrong shape.
    MissingField {
        /// The field name, from this module's fixed vocabulary.
        field: &'static str,
    },
    /// The controller refused the device password (result code `2`).
    Unauthorized,
    /// The controller refused the request with a documented or unknown result code.
    Refused {
        /// The result code the controller returned.
        code: i64,
        /// The documented meaning, or `unknown`.
        meaning: &'static str,
    },
}

impl fmt::Display for OsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { detail } => write!(f, "controller reply is unusable: {detail}"),
            Self::MissingField { field } => {
                write!(f, "controller reply carries no usable '{field}'")
            }
            Self::Unauthorized => f.write_str("the controller rejected the device password"),
            Self::Refused { code, meaning } => {
                write!(f, "the controller refused the request ({code}: {meaning})")
            }
        }
    }
}

impl std::error::Error for OsError {}

/// The documented meaning of a result code.
#[must_use]
pub fn result_meaning(code: i64) -> &'static str {
    match code {
        1 => "success",
        2 => "unauthorized",
        3 => "mismatch",
        16 => "data missing",
        17 => "out of range",
        18 => "data format error",
        19 => "RF code error",
        32 => "page not found",
        48 => "not permitted",
        64 => "upload failed",
        _ => "unknown",
    }
}

/// Why a wire request is being sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestPurpose {
    /// Read the per-zone open/closed bits.
    StationStatus,
    /// Read the controller variables.
    ControllerVariables,
    /// Read the zone names and attributes.
    StationNames,
    /// Read the controller options.
    Options,
    /// Open or close one zone.
    ManualRun,
    /// Stop every zone, or set a rain delay.
    ChangeVariables,
}

/// One request the shell must perform, described as a value.
///
/// The path is a compile-time literal and every parameter value is a decimal number this module
/// or [`crate::codec`] produced, so the target can never carry device-supplied text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireRequest {
    /// Why the request is being sent.
    pub purpose: RequestPurpose,
    /// The endpoint path, always one of this module's constants.
    pub path: &'static str,
    /// Ordered query parameters, without the password.
    pub params: Vec<(&'static str, String)>,
}

impl WireRequest {
    /// The request target without a password parameter.
    ///
    /// Used for a controller configured to ignore the password, and as the base for
    /// [`WireRequest::target_with_password`].
    #[must_use]
    pub fn target(&self) -> String {
        if self.params.is_empty() {
            return self.path.to_string();
        }
        let mut out = String::with_capacity(self.path.len() + 32);
        out.push_str(self.path);
        out.push('?');
        for (index, (name, value)) in self.params.iter().enumerate() {
            if index > 0 {
                out.push('&');
            }
            out.push_str(name);
            out.push('=');
            out.push_str(value);
        }
        out
    }

    /// The request target with the hashed device password appended.
    ///
    /// # Errors
    ///
    /// [`OsError::Malformed`] when `digest` is not a lowercase 32-character MD5 digest, so an
    /// arbitrary string can never be smuggled into the query.
    pub fn target_with_password(&self, digest: &str) -> Result<String, OsError> {
        if !md5::is_md5_hex(digest) {
            return Err(OsError::Malformed {
                detail: "device password hash is not a lowercase MD5 digest",
            });
        }
        let mut out = self.target();
        out.push(if self.params.is_empty() { '?' } else { '&' });
        out.push_str(PASSWORD_PARAM);
        out.push('=');
        out.push_str(digest);
        Ok(out)
    }
}

/// A read of the per-zone open/closed bits.
#[must_use]
pub fn station_status_request() -> WireRequest {
    WireRequest {
        purpose: RequestPurpose::StationStatus,
        path: STATION_STATUS_PATH,
        params: Vec::new(),
    }
}

/// A read of the controller variables.
#[must_use]
pub fn controller_request() -> WireRequest {
    WireRequest {
        purpose: RequestPurpose::ControllerVariables,
        path: CONTROLLER_PATH,
        params: Vec::new(),
    }
}

/// A read of the zone names and attributes.
#[must_use]
pub fn station_names_request() -> WireRequest {
    WireRequest {
        purpose: RequestPurpose::StationNames,
        path: STATION_NAMES_PATH,
        params: Vec::new(),
    }
}

/// A read of the controller options.
#[must_use]
pub fn options_request() -> WireRequest {
    WireRequest {
        purpose: RequestPurpose::Options,
        path: OPTIONS_PATH,
        params: Vec::new(),
    }
}

/// A manual run of one zone.
///
/// `seconds` is required when opening a zone and omitted when closing one, exactly as the API
/// reference specifies ("`t`: Time in seconds … Required when opening a zone").
#[must_use]
pub fn manual_run_request(station: u32, enable: bool, seconds: Option<u32>) -> WireRequest {
    let mut params = vec![
        ("sid", station.to_string()),
        ("en", u8::from(enable).to_string()),
    ];
    if let Some(seconds) = seconds {
        params.push(("t", seconds.to_string()));
    }
    WireRequest {
        purpose: RequestPurpose::ManualRun,
        path: MANUAL_RUN_PATH,
        params,
    }
}

/// Stop every running and queued zone (`rsn=1`).
#[must_use]
pub fn stop_all_request() -> WireRequest {
    WireRequest {
        purpose: RequestPurpose::ChangeVariables,
        path: CHANGE_VARIABLES_PATH,
        params: vec![("rsn", "1".to_string())],
    }
}

/// Set a rain delay of `hours` hours; `0` clears an active delay.
#[must_use]
pub fn rain_delay_request(hours: u32) -> WireRequest {
    WireRequest {
        purpose: RequestPurpose::ChangeVariables,
        path: CHANGE_VARIABLES_PATH,
        params: vec![("rd", hours.to_string())],
    }
}

/// Strips control characters from device-supplied text and bounds its length.
///
/// Zone names and the device name are operator-visible strings that arrive from the controller.
/// They are never used as a key, a schema tag or a request target; this keeps them safe to put in
/// a payload or a log line.
#[must_use]
pub fn sanitize_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_TEXT_BYTES));
    for character in raw.chars() {
        if out.len() + character.len_utf8() > MAX_TEXT_BYTES {
            break;
        }
        if character.is_control() {
            continue;
        }
        out.push(character);
    }
    out.trim().to_string()
}

/// Reads one bit of an LSB-first bitfield array, as the firmware encodes zone attributes.
///
/// `index` is a zone index; byte `index / 8` holds zones `0..=7` of that group in its low bits.
#[must_use]
pub fn bit_set(bits: &[u8], index: usize) -> bool {
    let Some(byte) = bits.get(index / 8) else {
        return false;
    };
    byte & (1 << (index % 8)) != 0
}

fn document(body: &[u8]) -> Result<Value, OsError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| OsError::Malformed {
        detail: "body is not JSON",
    })?;
    if !value.is_object() {
        return Err(OsError::Malformed {
            detail: "body is not a JSON object",
        });
    }
    if let Some(code) = value.get("result").and_then(Value::as_i64) {
        if code != RESULT_SUCCESS {
            return Err(if code == RESULT_UNAUTHORIZED {
                OsError::Unauthorized
            } else {
                OsError::Refused {
                    code,
                    meaning: result_meaning(code),
                }
            });
        }
    }
    Ok(value)
}

fn integer(value: &Value, key: &str) -> Option<i64> {
    value.get(key).and_then(Value::as_i64)
}

fn unsigned(value: &Value, key: &str) -> Option<u32> {
    integer(value, key).and_then(|raw| u32::try_from(raw).ok())
}

fn flag(value: &Value, key: &str) -> Option<bool> {
    match value.get(key) {
        Some(Value::Bool(raw)) => Some(*raw),
        Some(Value::Number(raw)) => raw.as_i64().map(|number| number != 0),
        _ => None,
    }
}

fn text(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(sanitize_text)
        .filter(|text| !text.is_empty())
}

fn bit_field(value: &Value, key: &str) -> Vec<u8> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|bytes| {
            bytes
                .iter()
                .filter_map(Value::as_i64)
                .filter(|byte| (0..=255).contains(byte))
                .map(|byte| byte as u8)
                .collect()
        })
        .unwrap_or_default()
}

/// The `/js` document: one open/closed bit per zone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StationStatusDoc {
    /// Open/closed bit per zone index, bounded by [`MAX_STATIONS`].
    pub open: Vec<bool>,
    /// The zone count the controller declared, when it declared one.
    pub declared_stations: Option<u32>,
}

/// Parses a `/js` reply.
///
/// # Errors
///
/// [`OsError::Malformed`], [`OsError::MissingField`] when `sn` is absent, or a refusal mapped
/// from a `result` code.
pub fn parse_station_status(body: &[u8]) -> Result<StationStatusDoc, OsError> {
    let doc = document(body)?;
    let entries = doc
        .get("sn")
        .and_then(Value::as_array)
        .ok_or(OsError::MissingField { field: "sn" })?;
    let open = entries
        .iter()
        .take(MAX_STATIONS)
        .map(|entry| match entry {
            Value::Bool(raw) => *raw,
            Value::Number(raw) => raw.as_i64().is_some_and(|number| number != 0),
            _ => false,
        })
        .collect();
    Ok(StationStatusDoc {
        open,
        declared_stations: unsigned(&doc, "nstations"),
    })
}

/// The `/jn` document: zone names plus the zone-disabled bitfields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StationNamesDoc {
    /// Sanitized zone name per zone index, bounded by [`MAX_STATIONS`].
    pub names: Vec<String>,
    /// Raw `stn_dis` bitfield bytes; see [`bit_set`].
    pub disabled_bits: Vec<u8>,
}

/// Parses a `/jn` reply.
///
/// # Errors
///
/// [`OsError::Malformed`] or a refusal mapped from a `result` code.
pub fn parse_station_names(body: &[u8]) -> Result<StationNamesDoc, OsError> {
    let doc = document(body)?;
    let names = doc
        .get("snames")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .take(MAX_STATIONS)
                .map(|entry| entry.as_str().map(sanitize_text).unwrap_or_default())
                .collect()
        })
        .unwrap_or_default();
    Ok(StationNamesDoc {
        names,
        disabled_bits: bit_field(&doc, "stn_dis"),
    })
}

/// One zone's entry in the controller's program-status array.
///
/// The firmware encodes `ps` as `[pid, rem, start, gid]` per zone: `pid` is the program index
/// (`0` when the zone is not running or queued), `rem` the remaining seconds, `start` the start
/// time and `gid` a sequential group id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProgramStatus {
    /// Program index; `0` means the zone is neither running nor queued.
    pub program_id: u32,
    /// Remaining run time in seconds, clamped to [`MAX_DEVICE_RUN_SECS`].
    pub remaining_secs: u32,
    /// Start time as reported, when it is a positive number.
    pub start_epoch: Option<i64>,
    /// Sequential group id, when reported.
    pub group_id: Option<u32>,
}

/// The `/jc` document, reduced to the variables this adapter projects.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ControllerDoc {
    /// Operation enable bit (`en`).
    pub enabled: Option<bool>,
    /// Sensor 1 status (`sn1`).
    pub sensor1_active: Option<bool>,
    /// Sensor 2 status (`sn2`).
    pub sensor2_active: Option<bool>,
    /// Rain delay flag (`rd`).
    pub rain_delay: Option<bool>,
    /// Rain delay stop time in epoch seconds (`rdst`).
    pub rain_delay_stop_epoch: Option<i64>,
    /// Device time in epoch seconds (`devt`).
    pub device_epoch: Option<i64>,
    /// Per-zone program status (`ps`), bounded by [`MAX_STATIONS`].
    pub program_status: Vec<ProgramStatus>,
    /// Pause state (`pq`).
    pub paused: Option<bool>,
    /// Number of queued or running zones (`nq`).
    pub queue_len: Option<u32>,
    /// Sanitized device name (`dname`).
    pub device_name: Option<String>,
    /// Number of 8-zone groups including the main controller (`nbrd`).
    pub board_count: Option<u32>,
}

/// Parses a `/jc` reply.
///
/// # Errors
///
/// [`OsError::Malformed`] or a refusal mapped from a `result` code.
pub fn parse_controller(body: &[u8]) -> Result<ControllerDoc, OsError> {
    let doc = document(body)?;
    let program_status = doc
        .get("ps")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .take(MAX_STATIONS)
                .map(|entry| {
                    let numbers: Vec<i64> = entry
                        .as_array()
                        .map(|values| values.iter().filter_map(Value::as_i64).collect())
                        .unwrap_or_default();
                    let program_id = numbers
                        .first()
                        .and_then(|raw| u32::try_from(*raw).ok())
                        .unwrap_or(0);
                    let remaining_secs = numbers
                        .get(1)
                        .and_then(|raw| u32::try_from(*raw).ok())
                        .unwrap_or(0)
                        .min(MAX_DEVICE_RUN_SECS);
                    let start_epoch = numbers.get(2).copied().filter(|raw| *raw > 0);
                    let group_id = numbers.get(3).and_then(|raw| u32::try_from(*raw).ok());
                    ProgramStatus {
                        program_id,
                        remaining_secs,
                        start_epoch,
                        group_id,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(ControllerDoc {
        enabled: flag(&doc, "en"),
        sensor1_active: flag(&doc, "sn1"),
        sensor2_active: flag(&doc, "sn2"),
        rain_delay: flag(&doc, "rd"),
        rain_delay_stop_epoch: integer(&doc, "rdst").filter(|raw| *raw > 0),
        device_epoch: integer(&doc, "devt").filter(|raw| *raw > 0),
        program_status,
        paused: flag(&doc, "pq"),
        queue_len: unsigned(&doc, "nq"),
        device_name: text(&doc, "dname"),
        board_count: unsigned(&doc, "nbrd"),
    })
}

/// The `/jo` document, reduced to the options this adapter projects.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OptionsDoc {
    /// Watering level in percent (`wl`), dropped when outside `0..=`[`MAX_WATER_LEVEL_PCT`].
    pub water_level_pct: Option<u32>,
    /// Sensor 1 type (`sn1t`); `1` means a rain sensor.
    pub sensor1_type: Option<u32>,
    /// Zero-based index of master zone 1, when one is configured (`mas`, which is 1-based and
    /// uses `0` for "none").
    pub master1_index: Option<u32>,
    /// Zero-based index of master zone 2, when one is configured (`mas2`).
    pub master2_index: Option<u32>,
    /// Whether the controller ignores the device password (`ipas`).
    pub ignore_password: Option<bool>,
}

/// Sensor type code of a rain sensor (`sn1t`).
pub const SENSOR_TYPE_RAIN: u32 = 1;

/// Parses a `/jo` reply.
///
/// # Errors
///
/// [`OsError::Malformed`] or a refusal mapped from a `result` code.
pub fn parse_options(body: &[u8]) -> Result<OptionsDoc, OsError> {
    let doc = document(body)?;
    let master = |key: &str| -> Option<u32> {
        unsigned(&doc, key)
            .filter(|raw| *raw > 0)
            .and_then(|raw| raw.checked_sub(1))
            .filter(|index| *index <= MAX_STATION_INDEX)
    };
    Ok(OptionsDoc {
        water_level_pct: unsigned(&doc, "wl").filter(|raw| *raw <= MAX_WATER_LEVEL_PCT),
        sensor1_type: unsigned(&doc, "sn1t").filter(|raw| *raw <= 255),
        master1_index: master("mas"),
        master2_index: master("mas2"),
        ignore_password: flag(&doc, "ipas"),
    })
}

/// Parses the `{"result": <code>}` reply every write returns.
///
/// # Errors
///
/// [`OsError::Unauthorized`] for code `2`, [`OsError::Refused`] for any other non-success code,
/// and [`OsError::Malformed`] or [`OsError::MissingField`] when the reply is not a result object.
pub fn parse_result(body: &[u8]) -> Result<(), OsError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| OsError::Malformed {
        detail: "body is not JSON",
    })?;
    let code = value
        .get("result")
        .and_then(Value::as_i64)
        .ok_or(OsError::MissingField { field: "result" })?;
    if code == RESULT_SUCCESS {
        return Ok(());
    }
    if code == RESULT_UNAUTHORIZED {
        return Err(OsError::Unauthorized);
    }
    Err(OsError::Refused {
        code,
        meaning: result_meaning(code),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_requests_carry_no_parameters() {
        assert_eq!(station_status_request().target(), "/js");
        assert_eq!(controller_request().target(), "/jc");
        assert_eq!(station_names_request().target(), "/jn");
        assert_eq!(options_request().target(), "/jo");
        assert_eq!(
            station_status_request().purpose,
            RequestPurpose::StationStatus
        );
    }

    #[test]
    fn manual_run_targets_use_the_documented_parameters() {
        assert_eq!(
            manual_run_request(3, true, Some(600)).target(),
            "/cm?sid=3&en=1&t=600"
        );
        assert_eq!(
            manual_run_request(0, false, None).target(),
            "/cm?sid=0&en=0"
        );
        assert_eq!(stop_all_request().target(), "/cv?rsn=1");
        assert_eq!(rain_delay_request(24).target(), "/cv?rd=24");
        assert_eq!(rain_delay_request(0).target(), "/cv?rd=0");
    }

    #[test]
    fn a_password_is_appended_only_as_a_validated_digest() {
        let request = manual_run_request(1, true, Some(60));
        assert_eq!(
            request
                .target_with_password("e0ff85143dfa717536cbb668cc8f8e8b")
                .unwrap(),
            "/cm?sid=1&en=1&t=60&pw=e0ff85143dfa717536cbb668cc8f8e8b"
        );
        assert_eq!(
            station_status_request()
                .target_with_password("d41d8cd98f00b204e9800998ecf8427e")
                .unwrap(),
            "/js?pw=d41d8cd98f00b204e9800998ecf8427e"
        );
        for bad in ["opendoor", "", "D41D8CD98F00B204E9800998ECF8427E", "abc"] {
            assert!(
                request.target_with_password(bad).is_err(),
                "{bad:?} must not become a password parameter"
            );
        }
    }

    #[test]
    fn parses_a_station_status_document() {
        let doc = parse_station_status(br#"{"sn":[1,1,0,0,0,0,0,0],"nstations":8}"#).unwrap();
        assert_eq!(
            doc.open,
            vec![true, true, false, false, false, false, false, false]
        );
        assert_eq!(doc.declared_stations, Some(8));
    }

    #[test]
    fn station_status_bounds_the_zone_count_and_needs_sn() {
        let long = format!(
            "{{\"sn\":[{}],\"nstations\":200}}",
            vec!["1"; 200].join(",")
        );
        let doc = parse_station_status(long.as_bytes()).unwrap();
        assert_eq!(doc.open.len(), MAX_STATIONS);
        assert_eq!(doc.declared_stations, Some(200));

        assert_eq!(
            parse_station_status(br#"{"nstations":8}"#),
            Err(OsError::MissingField { field: "sn" })
        );
        assert!(matches!(
            parse_station_status(b"not json"),
            Err(OsError::Malformed { .. })
        ));
        assert!(matches!(
            parse_station_status(b"[1,0]"),
            Err(OsError::Malformed { .. })
        ));
    }

    #[test]
    fn parses_zone_names_and_disabled_bitfields() {
        let doc = parse_station_names(
            br#"{"snames":["Front Lawn","Back Lawn","","S04"],"stn_dis":[2],"maxlen":32}"#,
        )
        .unwrap();
        assert_eq!(doc.names, vec!["Front Lawn", "Back Lawn", "", "S04"]);
        assert!(!bit_set(&doc.disabled_bits, 0));
        assert!(bit_set(&doc.disabled_bits, 1));
        assert!(!bit_set(&doc.disabled_bits, 2));
        assert!(
            !bit_set(&doc.disabled_bits, 9),
            "an absent byte reads as clear"
        );
    }

    #[test]
    fn parses_controller_variables_including_program_status() {
        let doc = parse_controller(
            br#"{"devt":1700000000,"nbrd":1,"en":1,"sn1":0,"sn2":0,"rd":1,"rdst":1700086400,
                 "pq":0,"nq":1,"dname":"Garden","ps":[[99,120,1699999940,0],[0,0,0,0]]}"#,
        )
        .unwrap();
        assert_eq!(doc.enabled, Some(true));
        assert_eq!(doc.sensor1_active, Some(false));
        assert_eq!(doc.rain_delay, Some(true));
        assert_eq!(doc.rain_delay_stop_epoch, Some(1_700_086_400));
        assert_eq!(doc.device_epoch, Some(1_700_000_000));
        assert_eq!(doc.paused, Some(false));
        assert_eq!(doc.queue_len, Some(1));
        assert_eq!(doc.device_name.as_deref(), Some("Garden"));
        assert_eq!(doc.board_count, Some(1));
        assert_eq!(doc.program_status.len(), 2);
        assert_eq!(doc.program_status[0].program_id, 99);
        assert_eq!(doc.program_status[0].remaining_secs, 120);
        assert_eq!(doc.program_status[0].start_epoch, Some(1_699_999_940));
        assert_eq!(doc.program_status[1].program_id, 0);
    }

    #[test]
    fn controller_parsing_drops_unusable_values_instead_of_guessing() {
        let doc =
            parse_controller(br#"{"en":"yes","rd":null,"rdst":0,"devt":-5,"ps":"nope"}"#).unwrap();
        assert_eq!(doc.enabled, None);
        assert_eq!(doc.rain_delay, None);
        assert_eq!(doc.rain_delay_stop_epoch, None);
        assert_eq!(doc.device_epoch, None);
        assert!(doc.program_status.is_empty());

        let clamped = parse_controller(br#"{"ps":[[99,999999,0,0]]}"#).unwrap();
        assert_eq!(
            clamped.program_status[0].remaining_secs,
            MAX_DEVICE_RUN_SECS
        );
        assert_eq!(clamped.program_status[0].start_epoch, None);
    }

    #[test]
    fn parses_options_and_converts_master_indices() {
        let doc = parse_options(br#"{"wl":85,"sn1t":1,"mas":3,"mas2":0,"ipas":0}"#).unwrap();
        assert_eq!(doc.water_level_pct, Some(85));
        assert_eq!(doc.sensor1_type, Some(SENSOR_TYPE_RAIN));
        assert_eq!(
            doc.master1_index,
            Some(2),
            "mas is 1-based with 0 meaning none"
        );
        assert_eq!(doc.master2_index, None);
        assert_eq!(doc.ignore_password, Some(false));

        let out_of_range = parse_options(br#"{"wl":999,"sn1t":999,"mas":99}"#).unwrap();
        assert_eq!(out_of_range.water_level_pct, None);
        assert_eq!(out_of_range.sensor1_type, None);
        assert_eq!(out_of_range.master1_index, None);
    }

    #[test]
    fn result_codes_map_to_documented_meanings() {
        assert_eq!(parse_result(br#"{"result":1}"#), Ok(()));
        assert_eq!(parse_result(br#"{"result":2}"#), Err(OsError::Unauthorized));
        assert_eq!(
            parse_result(br#"{"result":17}"#),
            Err(OsError::Refused {
                code: 17,
                meaning: "out of range"
            })
        );
        assert_eq!(
            parse_result(br#"{"result":48}"#),
            Err(OsError::Refused {
                code: 48,
                meaning: "not permitted"
            })
        );
        assert_eq!(
            parse_result(br#"{"result":999}"#),
            Err(OsError::Refused {
                code: 999,
                meaning: "unknown"
            })
        );
        assert_eq!(
            parse_result(br#"{"ok":true}"#),
            Err(OsError::MissingField { field: "result" })
        );
        assert!(matches!(
            parse_result(b"nope"),
            Err(OsError::Malformed { .. })
        ));
    }

    #[test]
    fn a_result_code_on_a_read_document_is_a_refusal() {
        assert_eq!(
            parse_station_status(br#"{"result":2}"#),
            Err(OsError::Unauthorized)
        );
        assert_eq!(
            parse_controller(br#"{"result":32}"#),
            Err(OsError::Refused {
                code: 32,
                meaning: "page not found"
            })
        );
    }

    #[test]
    fn sanitize_text_strips_control_bytes_and_bounds_length() {
        assert_eq!(sanitize_text("Front Lawn"), "Front Lawn");
        assert_eq!(sanitize_text("Front\r\nLawn\u{0}"), "FrontLawn");
        assert_eq!(sanitize_text("  padded  "), "padded");
        let long = "z".repeat(MAX_TEXT_BYTES * 2);
        assert_eq!(sanitize_text(&long).len(), MAX_TEXT_BYTES);
    }
}
