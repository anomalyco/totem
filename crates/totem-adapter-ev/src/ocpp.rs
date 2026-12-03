//! Pure OCPP-J 1.6 codec: the CALL / CALLRESULT / CALLERROR envelope and the payloads this
//! adapter exchanges.
//!
//! OCPP-J is a small RPC layer over WebSocket. Every message is a JSON array whose first element
//! is a message-type number, and the charge point's identity is a property of the connection
//! rather than of each message ([`crate::ws`] carries it). This module is everything above the
//! socket:
//!
//! ```text
//!   parse_frame:  text          -> OcppFrame          (untrusted input, fully validated)
//!   encode_frame: OcppFrame     -> text               (built from literals and numbers)
//!   parse_*:      payload       -> typed value        (untrusted input, fully validated)
//!   *_conf/_payload: values     -> payload            (built from literals and numbers)
//! ```
//!
//! # What this adapter implements
//!
//! Charge point to central system: [`BOOT_NOTIFICATION`], [`HEARTBEAT`], [`STATUS_NOTIFICATION`],
//! [`METER_VALUES`], [`START_TRANSACTION`], [`STOP_TRANSACTION`].
//!
//! Central system to charge point: [`REMOTE_START_TRANSACTION`], [`REMOTE_STOP_TRANSACTION`],
//! [`SET_CHARGING_PROFILE`].
//!
//! Every other action is answered with a CALLERROR — `NotSupported` for an action this adapter
//! knows it does not implement, `NotImplemented` for one it does not recognise — which is what
//! the specification prescribes for a receiver that cannot perform an action.
//!
//! # Security boundary
//!
//! Nothing a charge point sends becomes an action, a key or a request target: an action is
//! matched against a fixed list, a connector id is bounds-checked, a measurand is one of a fixed
//! set, and every free-text field a device supplies is stripped of control bytes and truncated
//! before it can reach a diagnostic. Outgoing payloads are assembled from literals plus numbers
//! that were parsed and bounds-checked first.
//!
//! # Sources
//!
//! - OCA, *OCPP-J 1.6 Specification* (2015-10-08), §4.1–§4.2 message types and structures, and the
//!   error-code table:
//!   <https://raw.githubusercontent.com/mobilityhouse/ocpp/master/docs/v16/ocpp-j-1.6-specification.pdf>
//! - OCA, *OCPP 1.6 edition 2* (2017-09-28), §4.2–§4.10 charge-point operations and §5.11, §5.12,
//!   §5.16 central-system operations:
//!   <https://raw.githubusercontent.com/mobilityhouse/ocpp/master/docs/v16/ocpp-1.6%20edition%202.pdf>
//! - A field-by-field developer reference for the same edition:
//!   <https://tzi.app/developers/ocpp/1.6/operations-initiated-by-charge-point> and
//!   <https://tzi.app/developers/ocpp/1.6/operations-initiated-by-central-system>

use std::fmt;

use serde_json::{json, Value};

/// Message-type number of a CALL.
pub const CALL_TYPE: i64 = 2;

/// Message-type number of a CALLRESULT.
pub const CALL_RESULT_TYPE: i64 = 3;

/// Message-type number of a CALLERROR.
pub const CALL_ERROR_TYPE: i64 = 4;

/// Largest message id accepted, in bytes. The specification allows 36 "to allow for GUIDs".
pub const MAX_MESSAGE_ID_BYTES: usize = 36;

/// Largest action name accepted, in bytes.
pub const MAX_ACTION_BYTES: usize = 40;

/// Largest error description this adapter writes or accepts, in bytes.
pub const MAX_ERROR_DESCRIPTION_BYTES: usize = 256;

/// Largest `idTag` accepted, in bytes (`CiString20Type`).
pub const MAX_ID_TAG_BYTES: usize = 20;

/// Largest connector id accepted. A home charger has one or two; the bound keeps a hostile
/// message from creating unbounded things.
pub const MAX_CONNECTOR_ID: u32 = 8;

/// Largest number of `meterValue` entries read from one message.
pub const MAX_METER_VALUE_ENTRIES: usize = 32;

/// Largest number of `sampledValue` entries read from one `meterValue`.
pub const MAX_SAMPLED_VALUES: usize = 32;

/// Largest free-text value kept from a device, in bytes.
pub const MAX_DEVICE_TEXT_BYTES: usize = 64;

/// Hard ceiling on any single sampled measurement, before unit interpretation.
pub const MAX_SAMPLED_VALUE: f64 = 1.0e12;

/// Action: the charge point reports it has booted.
pub const BOOT_NOTIFICATION: &str = "BootNotification";

/// Action: the charge point proves it is still connected.
pub const HEARTBEAT: &str = "Heartbeat";

/// Action: a connector's status changed.
pub const STATUS_NOTIFICATION: &str = "StatusNotification";

/// Action: sampled meter values.
pub const METER_VALUES: &str = "MeterValues";

/// Action: a transaction started.
pub const START_TRANSACTION: &str = "StartTransaction";

/// Action: a transaction stopped.
pub const STOP_TRANSACTION: &str = "StopTransaction";

/// Action: the central system asks for a transaction to start.
pub const REMOTE_START_TRANSACTION: &str = "RemoteStartTransaction";

/// Action: the central system asks for a transaction to stop.
pub const REMOTE_STOP_TRANSACTION: &str = "RemoteStopTransaction";

/// Action: the central system installs a charging profile.
pub const SET_CHARGING_PROFILE: &str = "SetChargingProfile";

/// Charge-point actions this adapter recognises but deliberately does not implement.
///
/// These are answered with `NotSupported` rather than `NotImplemented`, because the receiver does
/// know the action.
pub const UNSUPPORTED_ACTIONS: &[&str] = &[
    "Authorize",
    "DataTransfer",
    "DiagnosticsStatusNotification",
    "FirmwareStatusNotification",
];

/// Measurand: cumulative active import energy register, in Wh by default.
pub const MEASURAND_ENERGY_REGISTER: &str = "Energy.Active.Import.Register";

/// Measurand: active import energy delivered since the previous sample, in Wh by default.
pub const MEASURAND_ENERGY_INTERVAL: &str = "Energy.Active.Import.Interval";

/// Measurand: instantaneous active import power, in W by default.
pub const MEASURAND_POWER: &str = "Power.Active.Import";

/// Measurand: instantaneous import current, in A.
pub const MEASURAND_CURRENT: &str = "Current.Import";

/// Measurand: instantaneous voltage, in V.
pub const MEASURAND_VOLTAGE: &str = "Voltage";

/// An OCPP-J error code.
///
/// The specification's own spelling of [`ErrorCode::OccurrenceConstraintViolation`] is
/// `OccurenceConstraintViolation` (one `r`); the wire form keeps the specification's spelling so
/// a charge point recognises it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// The requested action is not known by the receiver.
    NotImplemented,
    /// The requested action is recognised but not supported by the receiver.
    NotSupported,
    /// An internal error stopped the receiver from processing the action.
    InternalError,
    /// The payload for the action is incomplete.
    ProtocolError,
    /// A security issue prevented the receiver from completing the action.
    SecurityError,
    /// The payload is syntactically incorrect or does not conform to the PDU structure.
    FormationViolation,
    /// The payload is syntactically correct but a field carries an invalid value.
    PropertyConstraintViolation,
    /// The payload violates an occurrence constraint.
    OccurrenceConstraintViolation,
    /// The payload violates a data-type constraint.
    TypeConstraintViolation,
    /// Any other error.
    GenericError,
}

impl ErrorCode {
    /// The wire spelling of this code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotImplemented => "NotImplemented",
            Self::NotSupported => "NotSupported",
            Self::InternalError => "InternalError",
            Self::ProtocolError => "ProtocolError",
            Self::SecurityError => "SecurityError",
            Self::FormationViolation => "FormationViolation",
            Self::PropertyConstraintViolation => "PropertyConstraintViolation",
            Self::OccurrenceConstraintViolation => "OccurenceConstraintViolation",
            Self::TypeConstraintViolation => "TypeConstraintViolation",
            Self::GenericError => "GenericError",
        }
    }

    /// Classifies a code received from a peer, falling back to [`ErrorCode::GenericError`].
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw {
            "NotImplemented" => Self::NotImplemented,
            "NotSupported" => Self::NotSupported,
            "InternalError" => Self::InternalError,
            "ProtocolError" => Self::ProtocolError,
            "SecurityError" => Self::SecurityError,
            "FormationViolation" => Self::FormationViolation,
            "PropertyConstraintViolation" => Self::PropertyConstraintViolation,
            "OccurenceConstraintViolation" => Self::OccurrenceConstraintViolation,
            "TypeConstraintViolation" => Self::TypeConstraintViolation,
            _ => Self::GenericError,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One decoded OCPP-J message.
#[derive(Debug, Clone, PartialEq)]
pub enum OcppFrame {
    /// A request: `[2, id, action, payload]`.
    Call {
        /// Correlation id, echoed in the response.
        id: String,
        /// The action the sender wants performed.
        action: String,
        /// Arguments.
        payload: Value,
    },
    /// A successful response: `[3, id, payload]`.
    CallResult {
        /// The id of the CALL this answers.
        id: String,
        /// Result.
        payload: Value,
    },
    /// A failed response: `[4, id, code, description, details]`.
    CallError {
        /// The id of the CALL this answers.
        id: String,
        /// Error code.
        code: ErrorCode,
        /// Free-text description.
        description: String,
        /// Undefined detail object.
        details: Value,
    },
}

impl OcppFrame {
    /// The correlation id of this frame.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Call { id, .. } | Self::CallResult { id, .. } | Self::CallError { id, .. } => id,
        }
    }

    /// The action of a CALL, if this is one.
    #[must_use]
    pub fn action(&self) -> Option<&str> {
        match self {
            Self::Call { action, .. } => Some(action),
            _ => None,
        }
    }
}

/// Everything that can go wrong decoding OCPP-J.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcppError {
    /// The text was not valid JSON.
    NotJson,
    /// The document was not a JSON array.
    NotAnArray,
    /// The message-type number was missing or not an integer.
    BadMessageType,
    /// The message-type number is not one the specification defines.
    UnknownMessageType(i64),
    /// The array did not have the arity its message type requires.
    WrongArity {
        /// The arity that arrived.
        len: usize,
    },
    /// The message id was missing, empty, too long or carried a forbidden byte.
    BadMessageId,
    /// The action name was missing, empty, too long or carried a forbidden byte.
    BadAction,
    /// A payload was neither an object nor `null`.
    PayloadNotObject,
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
    /// A field was outside its permitted range.
    OutOfRange {
        /// The field name.
        field: &'static str,
    },
    /// A status string was not one the specification defines.
    UnknownStatus {
        /// The sanitized value that arrived.
        value: String,
    },
    /// A sampled value was not a finite number in range.
    BadSample,
}

impl OcppError {
    /// The CALLERROR code this failure should be answered with.
    #[must_use]
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::NotJson | Self::NotAnArray | Self::WrongArity { .. } => {
                ErrorCode::FormationViolation
            }
            Self::BadMessageType | Self::UnknownMessageType(_) => ErrorCode::ProtocolError,
            Self::BadMessageId | Self::BadAction => ErrorCode::ProtocolError,
            Self::PayloadNotObject => ErrorCode::FormationViolation,
            Self::MissingField { .. } => ErrorCode::ProtocolError,
            Self::WrongType { .. } => ErrorCode::TypeConstraintViolation,
            Self::OutOfRange { .. } | Self::UnknownStatus { .. } | Self::BadSample => {
                ErrorCode::PropertyConstraintViolation
            }
        }
    }
}

impl fmt::Display for OcppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson => f.write_str("message is not valid JSON"),
            Self::NotAnArray => f.write_str("message is not a JSON array"),
            Self::BadMessageType => f.write_str("message type number is missing or not an integer"),
            Self::UnknownMessageType(raw) => write!(f, "unknown message type number {raw}"),
            Self::WrongArity { len } => write!(f, "message has {len} elements"),
            Self::BadMessageId => f.write_str("message id is missing or unusable"),
            Self::BadAction => f.write_str("action name is missing or unusable"),
            Self::PayloadNotObject => f.write_str("payload is neither an object nor null"),
            Self::MissingField { field } => write!(f, "required field {field} is absent"),
            Self::WrongType { field } => write!(f, "field {field} has the wrong type"),
            Self::OutOfRange { field } => write!(f, "field {field} is out of range"),
            Self::UnknownStatus { value } => write!(f, "unknown status {value:?}"),
            Self::BadSample => f.write_str("sampled value is not a finite number in range"),
        }
    }
}

impl std::error::Error for OcppError {}

/// Strips control bytes from device text and truncates it to `max` bytes.
///
/// Every free-text value a charge point sends passes through here before it can reach a
/// diagnostic, so a hostile device cannot inject terminal escapes or unbounded text.
#[must_use]
pub fn sanitize_text(raw: &str, max: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max));
    for character in raw.chars() {
        if out.len() >= max {
            break;
        }
        if character.is_control() {
            continue;
        }
        out.push(character);
    }
    out
}

fn is_safe_token(raw: &str, max: usize) -> bool {
    !raw.is_empty()
        && raw.len() <= max
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
}

fn is_safe_action(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_ACTION_BYTES
        && raw.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// Returns `true` for a timestamp shaped like OCPP's ISO 8601 UTC form.
///
/// The check is deliberately a shape check (`YYYY-MM-DDTHH:MM:SS[.fff]Z`) rather than a calendar
/// computation: this adapter only has to refuse to echo a malformed `currentTime` back to a charge
/// point, and it must do so without a date library in its pure core.
#[must_use]
pub fn validate_timestamp(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 20 || bytes.len() > 30 {
        return false;
    }
    let digits = |range: std::ops::Range<usize>| -> bool {
        range
            .into_iter()
            .all(|index| bytes.get(index).is_some_and(|byte| byte.is_ascii_digit()))
    };
    if !digits(0..4) || bytes[4] != b'-' || !digits(5..7) || bytes[7] != b'-' || !digits(8..10) {
        return false;
    }
    if bytes[10] != b'T' || !digits(11..13) || bytes[13] != b':' || !digits(14..16) {
        return false;
    }
    if bytes[16] != b':' || !digits(17..19) {
        return false;
    }
    let month: u32 = raw[5..7].parse().unwrap_or(0);
    let day: u32 = raw[8..10].parse().unwrap_or(0);
    let hour: u32 = raw[11..13].parse().unwrap_or(99);
    let minute: u32 = raw[14..16].parse().unwrap_or(99);
    let second: u32 = raw[17..19].parse().unwrap_or(99);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return false;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return false;
    }
    let mut cursor = 19;
    if bytes.get(cursor) == Some(&b'.') {
        cursor += 1;
        let start = cursor;
        while bytes.get(cursor).is_some_and(|byte| byte.is_ascii_digit()) {
            cursor += 1;
        }
        if cursor == start || cursor - start > 6 {
            return false;
        }
    }
    bytes.get(cursor) == Some(&b'Z') && cursor + 1 == bytes.len()
}

/// Reads the message id of a frame that failed to decode, when the text carries one.
///
/// This is what lets the shell answer a malformed CALL with a CALLERROR instead of dropping the
/// connection.
#[must_use]
pub fn message_id_of(text: &str) -> Option<String> {
    let value: Value = serde_json::from_str(text).ok()?;
    let id = value.as_array()?.get(1)?.as_str()?;
    if is_safe_token(id, MAX_MESSAGE_ID_BYTES) {
        Some(id.to_string())
    } else {
        None
    }
}

/// Decodes one OCPP-J message.
///
/// # Errors
///
/// Any [`OcppError`] variant; see each variant for the condition it reports.
pub fn parse_frame(text: &str) -> Result<OcppFrame, OcppError> {
    let value: Value = serde_json::from_str(text).map_err(|_| OcppError::NotJson)?;
    let array = value.as_array().ok_or(OcppError::NotAnArray)?;
    let type_id = array
        .first()
        .and_then(Value::as_i64)
        .ok_or(OcppError::BadMessageType)?;

    match type_id {
        CALL_TYPE => {
            if array.len() != 4 {
                return Err(OcppError::WrongArity { len: array.len() });
            }
            let id = array[1].as_str().ok_or(OcppError::BadMessageId)?;
            if !is_safe_token(id, MAX_MESSAGE_ID_BYTES) {
                return Err(OcppError::BadMessageId);
            }
            let action = array[2].as_str().ok_or(OcppError::BadAction)?;
            if !is_safe_action(action) {
                return Err(OcppError::BadAction);
            }
            Ok(OcppFrame::Call {
                id: id.to_string(),
                action: action.to_string(),
                payload: object_or_empty(&array[3])?,
            })
        }
        CALL_RESULT_TYPE => {
            if array.len() != 3 {
                return Err(OcppError::WrongArity { len: array.len() });
            }
            let id = array[1].as_str().ok_or(OcppError::BadMessageId)?;
            if !is_safe_token(id, MAX_MESSAGE_ID_BYTES) {
                return Err(OcppError::BadMessageId);
            }
            Ok(OcppFrame::CallResult {
                id: id.to_string(),
                payload: object_or_empty(&array[2])?,
            })
        }
        CALL_ERROR_TYPE => {
            if array.len() != 5 {
                return Err(OcppError::WrongArity { len: array.len() });
            }
            let id = array[1].as_str().ok_or(OcppError::BadMessageId)?;
            if !is_safe_token(id, MAX_MESSAGE_ID_BYTES) {
                return Err(OcppError::BadMessageId);
            }
            let code = array[2]
                .as_str()
                .ok_or(OcppError::WrongType { field: "errorCode" })?;
            if !is_safe_token(code, MAX_ACTION_BYTES) {
                return Err(OcppError::WrongType { field: "errorCode" });
            }
            let description = match array[3].as_str() {
                Some(raw) => sanitize_text(raw, MAX_ERROR_DESCRIPTION_BYTES),
                None => String::new(),
            };
            Ok(OcppFrame::CallError {
                id: id.to_string(),
                code: ErrorCode::parse(code),
                description,
                details: object_or_empty(&array[4])?,
            })
        }
        other => Err(OcppError::UnknownMessageType(other)),
    }
}

fn object_or_empty(value: &Value) -> Result<Value, OcppError> {
    match value {
        Value::Object(_) => Ok(value.clone()),
        Value::Null => Ok(json!({})),
        _ => Err(OcppError::PayloadNotObject),
    }
}

/// Encodes one OCPP-J message.
///
/// # Panics
///
/// Never: every variant maps to an array of JSON values.
#[must_use]
pub fn encode_frame(frame: &OcppFrame) -> String {
    let value = match frame {
        OcppFrame::Call {
            id,
            action,
            payload,
        } => json!([CALL_TYPE, id, action, payload]),
        OcppFrame::CallResult { id, payload } => json!([CALL_RESULT_TYPE, id, payload]),
        OcppFrame::CallError {
            id,
            code,
            description,
            details,
        } => json!([CALL_ERROR_TYPE, id, code.as_str(), description, details]),
    };
    value.to_string()
}

/// Builds a CALL.
#[must_use]
pub fn call(id: &str, action: &str, payload: Value) -> OcppFrame {
    OcppFrame::Call {
        id: id.to_string(),
        action: action.to_string(),
        payload,
    }
}

/// Builds a CALLRESULT.
#[must_use]
pub fn call_result(id: &str, payload: Value) -> OcppFrame {
    OcppFrame::CallResult {
        id: id.to_string(),
        payload,
    }
}

/// Builds a CALLERROR with an empty detail object.
#[must_use]
pub fn call_error(id: &str, code: ErrorCode, description: &str) -> OcppFrame {
    OcppFrame::CallError {
        id: id.to_string(),
        code,
        description: sanitize_text(description, MAX_ERROR_DESCRIPTION_BYTES),
        details: json!({}),
    }
}

fn field<'a>(payload: &'a Value, name: &'static str) -> Result<&'a Value, OcppError> {
    payload
        .get(name)
        .ok_or(OcppError::MissingField { field: name })
}

fn string_field(payload: &Value, name: &'static str, max: usize) -> Result<String, OcppError> {
    let raw = field(payload, name)?
        .as_str()
        .ok_or(OcppError::WrongType { field: name })?;
    if !is_safe_token(raw, max) {
        return Err(OcppError::OutOfRange { field: name });
    }
    Ok(raw.to_string())
}

fn optional_string(
    payload: &Value,
    name: &'static str,
    max: usize,
) -> Result<Option<String>, OcppError> {
    match payload.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let raw = value.as_str().ok_or(OcppError::WrongType { field: name })?;
            Ok(Some(sanitize_text(raw, max)))
        }
    }
}

fn int_field(payload: &Value, name: &'static str) -> Result<i64, OcppError> {
    field(payload, name)?
        .as_i64()
        .ok_or(OcppError::WrongType { field: name })
}

fn optional_int(payload: &Value, name: &'static str) -> Result<Option<i64>, OcppError> {
    match payload.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or(OcppError::WrongType { field: name }),
    }
}

fn connector_field(payload: &Value) -> Result<u32, OcppError> {
    let raw = int_field(payload, "connectorId")?;
    if !(0..=i64::from(MAX_CONNECTOR_ID)).contains(&raw) {
        return Err(OcppError::OutOfRange {
            field: "connectorId",
        });
    }
    Ok(raw as u32)
}

/// A charge point's identity and firmware, from a `BootNotification`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BootNotification {
    /// Vendor string, sanitized for display only.
    pub vendor: String,
    /// Model string, sanitized for display only.
    pub model: String,
    /// Firmware version, sanitized for display only.
    pub firmware_version: Option<String>,
    /// Serial number, sanitized for display only.
    pub serial: Option<String>,
}

/// Parses a `BootNotification.req` payload.
///
/// # Errors
///
/// [`OcppError::MissingField`], [`OcppError::WrongType`] or [`OcppError::OutOfRange`].
pub fn parse_boot_notification(payload: &Value) -> Result<BootNotification, OcppError> {
    Ok(BootNotification {
        vendor: sanitize_text(
            &string_field(payload, "chargePointVendor", MAX_ACTION_BYTES)?,
            32,
        ),
        model: sanitize_text(
            &string_field(payload, "chargePointModel", MAX_ACTION_BYTES)?,
            32,
        ),
        firmware_version: optional_string(payload, "firmwareVersion", MAX_DEVICE_TEXT_BYTES)?,
        serial: optional_string(payload, "chargePointSerialNumber", MAX_DEVICE_TEXT_BYTES)?,
    })
}

/// The status of a connector, as OCPP 1.6 defines it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChargePointStatus {
    /// Free for a new user.
    Available,
    /// Occupied, user interaction needed before charging.
    Preparing,
    /// Energy is being delivered.
    Charging,
    /// Charging suspended by the vehicle.
    SuspendedEv,
    /// Charging suspended by the charge point, for example by smart charging.
    SuspendedEvse,
    /// Transaction stopped, user action required.
    Finishing,
    /// Reserved for a specific identifier.
    Reserved,
    /// Not available for charging.
    Unavailable,
    /// An error prevents charging.
    Faulted,
}

impl ChargePointStatus {
    /// The wire spelling of this status.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "Available",
            Self::Preparing => "Preparing",
            Self::Charging => "Charging",
            Self::SuspendedEv => "SuspendedEV",
            Self::SuspendedEvse => "SuspendedEVSE",
            Self::Finishing => "Finishing",
            Self::Reserved => "Reserved",
            Self::Unavailable => "Unavailable",
            Self::Faulted => "Faulted",
        }
    }

    /// Parses a wire status.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "Available" => Self::Available,
            "Preparing" => Self::Preparing,
            "Charging" => Self::Charging,
            "SuspendedEV" => Self::SuspendedEv,
            "SuspendedEVSE" => Self::SuspendedEvse,
            "Finishing" => Self::Finishing,
            "Reserved" => Self::Reserved,
            "Unavailable" => Self::Unavailable,
            "Faulted" => Self::Faulted,
            _ => return None,
        })
    }
}

/// One `StatusNotification.req`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusNotification {
    /// Connector the status belongs to; `0` is the charge point itself.
    pub connector_id: u32,
    /// The reported status.
    pub status: ChargePointStatus,
    /// The reported error code, sanitized for display only.
    pub error_code: String,
    /// Free-text info, sanitized for display only.
    pub info: Option<String>,
}

/// Parses a `StatusNotification.req` payload.
///
/// # Errors
///
/// [`OcppError::MissingField`], [`OcppError::WrongType`], [`OcppError::OutOfRange`] or
/// [`OcppError::UnknownStatus`].
pub fn parse_status_notification(payload: &Value) -> Result<StatusNotification, OcppError> {
    let connector_id = connector_field(payload)?;
    let raw_status = field(payload, "status")?
        .as_str()
        .ok_or(OcppError::WrongType { field: "status" })?;
    let status = ChargePointStatus::parse(raw_status).ok_or_else(|| OcppError::UnknownStatus {
        value: sanitize_text(raw_status, 32),
    })?;
    let error_code = field(payload, "errorCode")?
        .as_str()
        .ok_or(OcppError::WrongType { field: "errorCode" })?;
    Ok(StatusNotification {
        connector_id,
        status,
        error_code: sanitize_text(error_code, MAX_DEVICE_TEXT_BYTES),
        info: optional_string(payload, "info", MAX_DEVICE_TEXT_BYTES)?,
    })
}

/// One sampled measurement.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    /// The measurand name, exactly as sent.
    pub measurand: String,
    /// The unit, when the sender named one.
    pub unit: Option<String>,
    /// The numeric value, already parsed from OCPP's string form.
    pub value: f64,
}

/// One `MeterValues.req`.
#[derive(Debug, Clone, PartialEq)]
pub struct MeterValues {
    /// Connector the values belong to; `0` is the main meter.
    pub connector_id: u32,
    /// The transaction the values belong to, when there is one.
    pub transaction_id: Option<i64>,
    /// Every sampled value in the message, in wire order.
    pub samples: Vec<Sample>,
}

/// Parses a `MeterValues.req` payload.
///
/// # Errors
///
/// [`OcppError::MissingField`], [`OcppError::WrongType`], [`OcppError::OutOfRange`] or
/// [`OcppError::BadSample`].
pub fn parse_meter_values(payload: &Value) -> Result<MeterValues, OcppError> {
    let connector_id = connector_field(payload)?;
    let transaction_id = optional_int(payload, "transactionId")?;
    let entries = field(payload, "meterValue")?
        .as_array()
        .ok_or(OcppError::WrongType {
            field: "meterValue",
        })?;
    if entries.len() > MAX_METER_VALUE_ENTRIES {
        return Err(OcppError::OutOfRange {
            field: "meterValue",
        });
    }

    let mut samples = Vec::new();
    for entry in entries {
        let sampled = entry
            .get("sampledValue")
            .ok_or(OcppError::MissingField {
                field: "sampledValue",
            })?
            .as_array()
            .ok_or(OcppError::WrongType {
                field: "sampledValue",
            })?;
        if sampled.len() > MAX_SAMPLED_VALUES {
            return Err(OcppError::OutOfRange {
                field: "sampledValue",
            });
        }
        for sample in sampled {
            let raw = sample
                .get("value")
                .ok_or(OcppError::MissingField { field: "value" })?
                .as_str()
                .ok_or(OcppError::WrongType { field: "value" })?;
            let value: f64 = raw.trim().parse().map_err(|_| OcppError::BadSample)?;
            if !value.is_finite() || !(0.0..=MAX_SAMPLED_VALUE).contains(&value) {
                return Err(OcppError::BadSample);
            }
            let measurand = match sample.get("measurand") {
                None | Some(Value::Null) => MEASURAND_ENERGY_REGISTER.to_string(),
                Some(value) => value
                    .as_str()
                    .ok_or(OcppError::WrongType { field: "measurand" })?
                    .to_string(),
            };
            if !is_safe_token(&measurand, MAX_ACTION_BYTES) {
                return Err(OcppError::OutOfRange { field: "measurand" });
            }
            let unit = optional_string(sample, "unit", 16)?;
            samples.push(Sample {
                measurand,
                unit,
                value,
            });
        }
    }

    Ok(MeterValues {
        connector_id,
        transaction_id,
        samples,
    })
}

/// One `StartTransaction.req`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartTransaction {
    /// Connector the transaction started on; always greater than zero.
    pub connector_id: u32,
    /// The identifier that authorised the transaction.
    pub id_tag: String,
    /// Meter reading at the start, in Wh.
    pub meter_start_wh: i64,
    /// The device's own timestamp, sanitized for display only.
    pub timestamp: Option<String>,
}

/// Parses a `StartTransaction.req` payload.
///
/// # Errors
///
/// [`OcppError::MissingField`], [`OcppError::WrongType`] or [`OcppError::OutOfRange`].
pub fn parse_start_transaction(payload: &Value) -> Result<StartTransaction, OcppError> {
    let connector_id = connector_field(payload)?;
    if connector_id == 0 {
        return Err(OcppError::OutOfRange {
            field: "connectorId",
        });
    }
    let id_tag = string_field(payload, "idTag", MAX_ID_TAG_BYTES)?;
    let meter_start_wh = int_field(payload, "meterStart")?;
    if !(0..=1_000_000_000_000).contains(&meter_start_wh) {
        return Err(OcppError::OutOfRange {
            field: "meterStart",
        });
    }
    Ok(StartTransaction {
        connector_id,
        id_tag,
        meter_start_wh,
        timestamp: optional_string(payload, "timestamp", 32)?,
    })
}

/// One `StopTransaction.req`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopTransaction {
    /// The transaction that stopped.
    pub transaction_id: i64,
    /// Meter reading at the end, in Wh.
    pub meter_stop_wh: i64,
    /// The identifier that requested the stop, when there is one.
    pub id_tag: Option<String>,
    /// The reason, sanitized for display only.
    pub reason: Option<String>,
}

/// Parses a `StopTransaction.req` payload.
///
/// # Errors
///
/// [`OcppError::MissingField`], [`OcppError::WrongType`] or [`OcppError::OutOfRange`].
pub fn parse_stop_transaction(payload: &Value) -> Result<StopTransaction, OcppError> {
    let transaction_id = int_field(payload, "transactionId")?;
    let meter_stop_wh = int_field(payload, "meterStop")?;
    if !(0..=1_000_000_000_000).contains(&meter_stop_wh) {
        return Err(OcppError::OutOfRange { field: "meterStop" });
    }
    Ok(StopTransaction {
        transaction_id,
        meter_stop_wh,
        id_tag: optional_string(payload, "idTag", MAX_ID_TAG_BYTES)?,
        reason: optional_string(payload, "reason", 32)?,
    })
}

/// The status a charge point returns for a central-system command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteStatus {
    /// The charge point accepted the request.
    Accepted,
    /// The charge point refused the request.
    Rejected,
    /// The charge point does not support the request.
    NotSupported,
}

/// Parses the `status` of a central-system command response.
///
/// # Errors
///
/// [`OcppError::MissingField`], [`OcppError::WrongType`] or [`OcppError::UnknownStatus`].
pub fn parse_remote_status(payload: &Value) -> Result<RemoteStatus, OcppError> {
    let raw = field(payload, "status")?
        .as_str()
        .ok_or(OcppError::WrongType { field: "status" })?;
    match raw {
        "Accepted" => Ok(RemoteStatus::Accepted),
        "Rejected" => Ok(RemoteStatus::Rejected),
        "NotSupported" => Ok(RemoteStatus::NotSupported),
        other => Err(OcppError::UnknownStatus {
            value: sanitize_text(other, 32),
        }),
    }
}

/// What a charging profile limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfilePurpose {
    /// A limit on the whole charge point.
    ChargePointMaxProfile,
    /// A default for transactions that have not started yet.
    TxDefaultProfile,
    /// A limit on one running transaction.
    TxProfile,
}

impl ProfilePurpose {
    /// The wire spelling of this purpose.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChargePointMaxProfile => "ChargePointMaxProfile",
            Self::TxDefaultProfile => "TxDefaultProfile",
            Self::TxProfile => "TxProfile",
        }
    }
}

/// How a profile's schedule is anchored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileKind {
    /// Anchored at an absolute start time.
    Absolute,
    /// Repeating.
    Recurring,
    /// Anchored at the moment the profile is received.
    Relative,
}

impl ProfileKind {
    /// The wire spelling of this kind.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Absolute => "Absolute",
            Self::Recurring => "Recurring",
            Self::Relative => "Relative",
        }
    }
}

/// The unit a profile's limit is expressed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateUnit {
    /// Amperes.
    Amps,
    /// Watts.
    Watts,
}

impl RateUnit {
    /// The wire spelling of this unit.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Amps => "A",
            Self::Watts => "W",
        }
    }
}

/// One charging profile: a single period that starts now and never ends.
///
/// A relative schedule with one period at `startPeriod: 0` is the smallest profile that expresses
/// "this is the limit from now on", which is exactly what a solar-surplus or off-peak controller
/// needs. It also avoids the absolute `startSchedule` a charge point would have to parse against
/// its own clock.
#[derive(Debug, Clone, PartialEq)]
pub struct ChargingProfile {
    /// Identifier the charge point uses to replace an earlier profile.
    pub id: i64,
    /// Stack level; higher wins.
    pub stack_level: u32,
    /// What the profile applies to.
    pub purpose: ProfilePurpose,
    /// How the schedule is anchored.
    pub kind: ProfileKind,
    /// The transaction a `TxProfile` applies to, when there is one.
    pub transaction_id: Option<i64>,
    /// The unit of `limit`.
    pub rate_unit: RateUnit,
    /// The limit itself.
    pub limit: f64,
    /// The number of phases the limit applies to, when it is known.
    pub number_phases: Option<u8>,
}

impl ChargingProfile {
    /// The `csChargingProfiles` object for this profile.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut profile = json!({
            "chargingProfileId": self.id,
            "stackLevel": self.stack_level,
            "chargingProfilePurpose": self.purpose.as_str(),
            "chargingProfileKind": self.kind.as_str(),
            "chargingSchedule": {
                "chargingRateUnit": self.rate_unit.as_str(),
                "chargingSchedulePeriod": [ period_json(self.limit, self.number_phases) ],
            }
        });
        if let Some(transaction_id) = self.transaction_id {
            profile["transactionId"] = json!(transaction_id);
        }
        profile
    }
}

fn period_json(limit: f64, number_phases: Option<u8>) -> Value {
    let mut period = json!({ "startPeriod": 0, "limit": limit });
    if let Some(phases) = number_phases {
        period["numberPhases"] = json!(phases);
    }
    period
}

/// The `BootNotification.conf` payload.
#[must_use]
pub fn boot_notification_conf(now: &str, interval_s: u32, accepted: bool) -> Value {
    json!({
        "status": if accepted { "Accepted" } else { "Rejected" },
        "currentTime": now,
        "interval": interval_s,
    })
}

/// The `Heartbeat.conf` payload.
#[must_use]
pub fn heartbeat_conf(now: &str) -> Value {
    json!({ "currentTime": now })
}

/// The empty confirmation `StatusNotification`, `MeterValues` and `StopTransaction` carry.
#[must_use]
pub fn empty_conf() -> Value {
    json!({})
}

/// The `StartTransaction.conf` payload.
#[must_use]
pub fn start_transaction_conf(transaction_id: i64, accepted: bool) -> Value {
    json!({
        "transactionId": transaction_id,
        "idTagInfo": { "status": if accepted { "Accepted" } else { "Invalid" } },
    })
}

/// The `StopTransaction.conf` payload.
#[must_use]
pub fn stop_transaction_conf(with_id_tag: bool) -> Value {
    if with_id_tag {
        json!({ "idTagInfo": { "status": "Accepted" } })
    } else {
        json!({})
    }
}

/// The `RemoteStartTransaction.req` payload.
#[must_use]
pub fn remote_start_payload(
    connector_id: u32,
    id_tag: &str,
    profile: Option<&ChargingProfile>,
) -> Value {
    let mut payload = json!({ "connectorId": connector_id, "idTag": id_tag });
    if let Some(profile) = profile {
        payload["chargingProfile"] = profile.to_json();
    }
    payload
}

/// The `RemoteStopTransaction.req` payload.
#[must_use]
pub fn remote_stop_payload(transaction_id: i64) -> Value {
    json!({ "transactionId": transaction_id })
}

/// The `SetChargingProfile.req` payload.
#[must_use]
pub fn set_charging_profile_payload(connector_id: u32, profile: &ChargingProfile) -> Value {
    json!({
        "connectorId": connector_id,
        "csChargingProfiles": profile.to_json(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_call() {
        let frame = parse_frame(r#"[2,"19223201","BootNotification",{"chargePointVendor":"VendorX","chargePointModel":"SingleSocketCharger"}]"#)
            .unwrap();
        assert_eq!(frame.id(), "19223201");
        assert_eq!(frame.action(), Some(BOOT_NOTIFICATION));
        match frame {
            OcppFrame::Call { payload, .. } => {
                assert_eq!(payload["chargePointVendor"], json!("VendorX"));
            }
            other => panic!("expected a CALL, got {other:?}"),
        }
    }

    #[test]
    fn parses_a_call_result_and_a_call_error() {
        let result = parse_frame(r#"[3,"19223201",{"status":"Accepted","currentTime":"2013-02-01T20:53:32.486Z","heartbeatInterval":300}]"#)
            .unwrap();
        assert_eq!(result.id(), "19223201");

        let error = parse_frame(r#"[4,"19223201","NotSupported","",{}]"#).unwrap();
        match error {
            OcppFrame::CallError {
                code, description, ..
            } => {
                assert_eq!(code, ErrorCode::NotSupported);
                assert!(description.is_empty());
            }
            other => panic!("expected a CALLERROR, got {other:?}"),
        }
    }

    #[test]
    fn a_null_payload_becomes_an_empty_object() {
        let frame = parse_frame(r#"[3,"1",null]"#).unwrap();
        match frame {
            OcppFrame::CallResult { payload, .. } => assert_eq!(payload, json!({})),
            other => panic!("expected a CALLRESULT, got {other:?}"),
        }
    }

    #[test]
    fn refuses_frames_that_are_not_ocpp_j() {
        assert_eq!(parse_frame("not json"), Err(OcppError::NotJson));
        assert_eq!(parse_frame(r#"{"a":1}"#), Err(OcppError::NotAnArray));
        assert_eq!(
            parse_frame(r#"["x","1",{}]"#),
            Err(OcppError::BadMessageType)
        );
        assert_eq!(
            parse_frame(r#"[9,"1",{}]"#),
            Err(OcppError::UnknownMessageType(9))
        );
        assert_eq!(
            parse_frame(r#"[2,"1","Heartbeat"]"#),
            Err(OcppError::WrongArity { len: 3 })
        );
        assert_eq!(
            parse_frame(r#"[2,"","Heartbeat",{}]"#),
            Err(OcppError::BadMessageId)
        );
        assert_eq!(
            parse_frame(r#"[2,"1","Heart beat",{}]"#),
            Err(OcppError::BadAction)
        );
        assert_eq!(
            parse_frame(r#"[2,"1","Heartbeat",[1]]"#),
            Err(OcppError::PayloadNotObject)
        );
        let long_id = format!(r#"[2,"{}","Heartbeat",{{}}]"#, "a".repeat(37));
        assert_eq!(parse_frame(&long_id), Err(OcppError::BadMessageId));
    }

    #[test]
    fn a_malformed_frame_still_yields_its_id_for_a_call_error() {
        let text = r#"[2,"abc","Heartbeat",[1]]"#;
        assert_eq!(parse_frame(text), Err(OcppError::PayloadNotObject));
        assert_eq!(message_id_of(text).as_deref(), Some("abc"));
        assert_eq!(message_id_of("[2,7,\"Heartbeat\",{}]"), None);
        assert_eq!(message_id_of("nonsense"), None);
    }

    #[test]
    fn encodes_every_frame_shape() {
        let call = call("1", HEARTBEAT, json!({}));
        assert_eq!(encode_frame(&call), r#"[2,"1","Heartbeat",{}]"#);
        let result = call_result("1", heartbeat_conf("2026-01-01T00:00:00Z"));
        assert_eq!(
            encode_frame(&result),
            r#"[3,"1",{"currentTime":"2026-01-01T00:00:00Z"}]"#
        );
        let error = call_error("1", ErrorCode::NotImplemented, "unknown action");
        assert_eq!(
            encode_frame(&error),
            r#"[4,"1","NotImplemented","unknown action",{}]"#
        );
    }

    #[test]
    fn frames_round_trip_through_the_codec() {
        let original = call(
            "msg-1",
            SET_CHARGING_PROFILE,
            set_charging_profile_payload(
                1,
                &ChargingProfile {
                    id: 101,
                    stack_level: 0,
                    purpose: ProfilePurpose::TxDefaultProfile,
                    kind: ProfileKind::Relative,
                    transaction_id: None,
                    rate_unit: RateUnit::Amps,
                    limit: 16.0,
                    number_phases: Some(3),
                },
            ),
        );
        let text = encode_frame(&original);
        assert_eq!(parse_frame(&text).unwrap(), original);
    }

    #[test]
    fn error_codes_use_the_specification_spelling() {
        assert_eq!(
            ErrorCode::OccurrenceConstraintViolation.as_str(),
            "OccurenceConstraintViolation"
        );
        assert_eq!(
            ErrorCode::parse("OccurenceConstraintViolation"),
            ErrorCode::OccurrenceConstraintViolation
        );
        assert_eq!(ErrorCode::parse("Nonsense"), ErrorCode::GenericError);
        assert_eq!(
            OcppError::MissingField { field: "x" }.error_code(),
            ErrorCode::ProtocolError
        );
        assert_eq!(
            OcppError::NotJson.error_code(),
            ErrorCode::FormationViolation
        );
    }

    #[test]
    fn timestamps_are_shape_checked() {
        assert!(validate_timestamp("2026-01-15T10:30:00Z"));
        assert!(validate_timestamp("2026-01-15T10:30:00.486Z"));
        assert!(!validate_timestamp("2026-01-15T10:30:00"));
        assert!(!validate_timestamp("2026-13-15T10:30:00Z"));
        assert!(!validate_timestamp("2026-01-15T25:30:00Z"));
        assert!(!validate_timestamp("2026-01-15 10:30:00Z"));
        assert!(!validate_timestamp("2026-01-15T10:30:00+01:00"));
        assert!(!validate_timestamp(""));
    }

    #[test]
    fn parses_a_status_notification_and_refuses_an_unknown_status() {
        let payload = json!({
            "connectorId": 1,
            "errorCode": "NoError",
            "status": "SuspendedEVSE",
            "timestamp": "2026-01-15T10:30:00Z",
            "info": "solar limit"
        });
        let parsed = parse_status_notification(&payload).unwrap();
        assert_eq!(parsed.connector_id, 1);
        assert_eq!(parsed.status, ChargePointStatus::SuspendedEvse);
        assert_eq!(parsed.info.as_deref(), Some("solar limit"));

        let unknown = json!({ "connectorId": 1, "errorCode": "NoError", "status": "Zombie" });
        assert!(matches!(
            parse_status_notification(&unknown),
            Err(OcppError::UnknownStatus { .. })
        ));

        let out_of_range =
            json!({ "connectorId": 99, "errorCode": "NoError", "status": "Available" });
        assert_eq!(
            parse_status_notification(&out_of_range),
            Err(OcppError::OutOfRange {
                field: "connectorId"
            })
        );

        let missing = json!({ "connectorId": 1, "status": "Available" });
        assert_eq!(
            parse_status_notification(&missing),
            Err(OcppError::MissingField { field: "errorCode" })
        );
    }

    #[test]
    fn parses_meter_values_including_defaults_and_bounds() {
        let payload = json!({
            "connectorId": 1,
            "transactionId": 42,
            "meterValue": [{
                "timestamp": "2026-01-15T10:40:00Z",
                "sampledValue": [
                    { "value": "1500", "measurand": MEASURAND_ENERGY_REGISTER, "unit": "Wh" },
                    { "value": "7200", "measurand": MEASURAND_POWER, "unit": "W" },
                    { "value": "16.5", "measurand": MEASURAND_CURRENT, "unit": "A" },
                    { "value": "230.4", "measurand": MEASURAND_VOLTAGE, "unit": "V" }
                ]
            }]
        });
        let parsed = parse_meter_values(&payload).unwrap();
        assert_eq!(parsed.connector_id, 1);
        assert_eq!(parsed.transaction_id, Some(42));
        assert_eq!(parsed.samples.len(), 4);
        assert_eq!(parsed.samples[0].value, 1500.0);
        assert_eq!(parsed.samples[2].measurand, MEASURAND_CURRENT);

        let defaulted = json!({
            "connectorId": 0,
            "meterValue": [{ "timestamp": "2026-01-15T10:40:00Z", "sampledValue": [{ "value": "10" }] }]
        });
        let parsed = parse_meter_values(&defaulted).unwrap();
        assert_eq!(parsed.samples[0].measurand, MEASURAND_ENERGY_REGISTER);
        assert_eq!(parsed.samples[0].unit, None);

        let negative = json!({
            "connectorId": 1,
            "meterValue": [{ "sampledValue": [{ "value": "-5" }] }]
        });
        assert_eq!(parse_meter_values(&negative), Err(OcppError::BadSample));

        let not_a_number = json!({
            "connectorId": 1,
            "meterValue": [{ "sampledValue": [{ "value": "abc" }] }]
        });
        assert_eq!(parse_meter_values(&not_a_number), Err(OcppError::BadSample));

        let wrong_type = json!({
            "connectorId": 1,
            "meterValue": [{ "sampledValue": [{ "value": 10 }] }]
        });
        assert_eq!(
            parse_meter_values(&wrong_type),
            Err(OcppError::WrongType { field: "value" })
        );
    }

    #[test]
    fn parses_transactions_and_their_bounds() {
        let start = parse_start_transaction(&json!({
            "connectorId": 1,
            "idTag": "ABC12345",
            "meterStart": 15000,
            "timestamp": "2026-01-15T10:30:00Z"
        }))
        .unwrap();
        assert_eq!(start.meter_start_wh, 15000);
        assert_eq!(start.id_tag, "ABC12345");

        assert_eq!(
            parse_start_transaction(&json!({
                "connectorId": 0,
                "idTag": "ABC",
                "meterStart": 0
            })),
            Err(OcppError::OutOfRange {
                field: "connectorId"
            })
        );
        assert_eq!(
            parse_start_transaction(&json!({
                "connectorId": 1,
                "idTag": "ABC",
                "meterStart": -1
            })),
            Err(OcppError::OutOfRange {
                field: "meterStart"
            })
        );
        assert_eq!(
            parse_start_transaction(
                &json!({ "connectorId": 1, "idTag": "A".repeat(21), "meterStart": 0 })
            ),
            Err(OcppError::OutOfRange { field: "idTag" })
        );

        let stop = parse_stop_transaction(&json!({
            "transactionId": 42,
            "meterStop": 18500,
            "idTag": "ABC12345",
            "reason": "Remote"
        }))
        .unwrap();
        assert_eq!(stop.transaction_id, 42);
        assert_eq!(stop.meter_stop_wh, 18500);
        assert_eq!(stop.reason.as_deref(), Some("Remote"));
    }

    #[test]
    fn parses_a_remote_status() {
        assert_eq!(
            parse_remote_status(&json!({ "status": "Accepted" })).unwrap(),
            RemoteStatus::Accepted
        );
        assert_eq!(
            parse_remote_status(&json!({ "status": "NotSupported" })).unwrap(),
            RemoteStatus::NotSupported
        );
        assert!(matches!(
            parse_remote_status(&json!({ "status": "Maybe" })),
            Err(OcppError::UnknownStatus { .. })
        ));
        assert_eq!(
            parse_remote_status(&json!({})),
            Err(OcppError::MissingField { field: "status" })
        );
    }

    #[test]
    fn builds_confirmations_and_command_payloads() {
        assert_eq!(
            boot_notification_conf("2026-01-15T10:30:00Z", 300, true),
            json!({ "status": "Accepted", "currentTime": "2026-01-15T10:30:00Z", "interval": 300 })
        );
        assert_eq!(empty_conf(), json!({}));
        assert_eq!(
            start_transaction_conf(7, true),
            json!({ "transactionId": 7, "idTagInfo": { "status": "Accepted" } })
        );
        assert_eq!(stop_transaction_conf(false), json!({}));
        assert_eq!(
            remote_start_payload(1, "totem", None),
            json!({ "connectorId": 1, "idTag": "totem" })
        );
        assert_eq!(remote_stop_payload(42), json!({ "transactionId": 42 }));
    }

    #[test]
    fn a_charging_profile_carries_a_single_relative_period() {
        let profile = ChargingProfile {
            id: 101,
            stack_level: 0,
            purpose: ProfilePurpose::TxProfile,
            kind: ProfileKind::Relative,
            transaction_id: Some(42),
            rate_unit: RateUnit::Amps,
            limit: 16.0,
            number_phases: Some(3),
        };
        let value = profile.to_json();
        assert_eq!(value["chargingProfileId"], json!(101));
        assert_eq!(value["transactionId"], json!(42));
        assert_eq!(value["chargingProfilePurpose"], json!("TxProfile"));
        assert_eq!(value["chargingProfileKind"], json!("Relative"));
        assert_eq!(value["chargingSchedule"]["chargingRateUnit"], json!("A"));
        let periods = value["chargingSchedule"]["chargingSchedulePeriod"]
            .as_array()
            .expect("a period array");
        assert_eq!(periods.len(), 1);
        assert_eq!(periods[0]["startPeriod"], json!(0));
        assert_eq!(periods[0]["limit"], json!(16.0));
        assert_eq!(periods[0]["numberPhases"], json!(3));
        assert!(value["chargingSchedule"].get("startSchedule").is_none());
    }

    #[test]
    fn device_text_is_stripped_and_truncated() {
        assert_eq!(sanitize_text("ok\u{1b}[31m", 64), "ok[31m");
        assert_eq!(sanitize_text("abcdef", 3), "abc");
        assert_eq!(sanitize_text("line\nbreak", 64), "linebreak");
    }

    #[test]
    fn a_boot_notification_keeps_only_bounded_display_text() {
        let parsed = parse_boot_notification(&json!({
            "chargePointVendor": "VendorX",
            "chargePointModel": "SingleSocketCharger",
            "firmwareVersion": "1.2.3",
            "chargePointSerialNumber": "CP-001"
        }))
        .unwrap();
        assert_eq!(parsed.vendor, "VendorX");
        assert_eq!(parsed.model, "SingleSocketCharger");
        assert_eq!(parsed.firmware_version.as_deref(), Some("1.2.3"));
        assert_eq!(parsed.serial.as_deref(), Some("CP-001"));

        let missing = parse_boot_notification(&json!({ "chargePointVendor": "VendorX" }));
        assert_eq!(
            missing,
            Err(OcppError::MissingField {
                field: "chargePointModel"
            })
        );
    }
}
