//! Errors for the alarm panel adapter.
//!
//! Every variant carries a stable machine-readable [`AlarmError::code`] so a rejected Request
//! answers with a correlated `adapter.error@1` Response a Flow can branch on, never with a
//! panic or a silently ignored payload. No variant ever carries a plaintext PIN: the only PIN
//! information that can appear is a fixed reason string and, at most, a user slot number.

use thiserror::Error;

use crate::pin::PinError;

/// Result alias used by configuration, PIN and reducer code.
pub type AlarmResult<T> = Result<T, AlarmError>;

/// Everything that can go wrong while validating configuration or reducing an alarm input.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AlarmError {
    /// Configuration is structurally invalid before the adapter ever starts.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// A configured path is not a valid absolute Totem path.
    #[error("invalid path '{path}': {reason}")]
    InvalidPath {
        /// The offending path exactly as configured.
        path: String,
        /// Why it was rejected.
        reason: String,
    },

    /// A path is not inside the adapter's `owned_prefix`.
    #[error("path '{path}' is outside the adapter owned prefix '{prefix}'")]
    OutsideOwnedPrefix {
        /// The offending path.
        path: String,
        /// The adapter's owned prefix.
        prefix: String,
    },

    /// Two configured entries claim the same path or slot.
    #[error("duplicate {what} '{value}'")]
    Duplicate {
        /// What was duplicated.
        what: &'static str,
        /// The duplicated value.
        value: String,
    },

    /// A display name is empty, too long, padded, or contains control characters.
    #[error("invalid name: {0}")]
    InvalidName(String),

    /// A bounded collection or count exceeds its hard cap.
    #[error("too many {what}: {actual} exceeds the maximum of {max}")]
    TooMany {
        /// What was being bounded.
        what: &'static str,
        /// How many were requested.
        actual: usize,
        /// The hard cap.
        max: usize,
    },

    /// A numeric setting is outside its allowed range.
    #[error("{field} value {value} is outside the allowed range {min}..={max}")]
    OutOfRange {
        /// Name of the offending field.
        field: &'static str,
        /// The rejected value.
        value: i64,
        /// Inclusive lower bound.
        min: i64,
        /// Inclusive upper bound.
        max: i64,
    },

    /// A configured sensor kind cannot live in the zone it was assigned.
    #[error("sensor '{path}' of kind {kind} cannot be configured in zone {zone}")]
    InvalidZone {
        /// The sensor path.
        path: String,
        /// The sensor kind.
        kind: &'static str,
        /// The rejected zone.
        zone: &'static str,
    },

    /// A PIN is malformed (empty, too short, too long, padded or contains control bytes).
    #[error("invalid PIN: {0}")]
    InvalidPin(PinError),

    /// A Request that changes the arm state did not carry a PIN but the configuration requires one.
    #[error("a PIN is required for this action")]
    MissingPin,

    /// The supplied PIN did not match any user slot.
    #[error("the supplied PIN is not valid")]
    InvalidPinValue,

    /// The presented user slot or global throttle is locked out.
    #[error("PIN entry is locked out; retry after the lockout window")]
    PinLockedOut,

    /// A valid user does not hold the permission this action needs.
    #[error("user is not permitted to perform this action")]
    Forbidden,

    /// Arming was refused because a non-bypassed contact sensor is open.
    #[error("open contact sensors prevent arming: {sensors}")]
    OpenSensors {
        /// Comma-separated configured sensor paths, in deterministic path order.
        sensors: String,
    },

    /// The current alarm mode does not allow the requested transition.
    #[error("invalid alarm transition from {mode}: {reason}")]
    InvalidTransition {
        /// Current mode wire name.
        mode: &'static str,
        /// Fixed reason string.
        reason: &'static str,
    },

    /// A request named a sensor this adapter does not watch.
    #[error("unknown sensor path '{0}'")]
    UnknownSensor(String),

    /// A control payload omitted a required field.
    #[error("control payload is missing '{0}'")]
    MissingField(&'static str),

    /// A control payload named an unknown action or arm mode.
    #[error("unsupported control value '{0}'")]
    UnsupportedValue(String),

    /// A configured PIN hash is structurally invalid or uses unsafe parameters.
    #[error("invalid PIN hash: {0}")]
    InvalidPinHash(PinError),

    /// Anything else that is a rejected input rather than a bug.
    #[error("{0}")]
    Invalid(String),
}

impl AlarmError {
    /// Returns a stable machine-readable code for correlated `adapter.error@1` responses.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "invalid_config",
            Self::InvalidPath { .. } => "invalid_path",
            Self::OutsideOwnedPrefix { .. } => "outside_owned_prefix",
            Self::Duplicate { .. } => "duplicate",
            Self::InvalidName(_) => "invalid_name",
            Self::TooMany { .. } => "too_many",
            Self::OutOfRange { .. } => "out_of_range",
            Self::InvalidZone { .. } => "invalid_zone",
            Self::InvalidPin(_) | Self::InvalidPinValue => "invalid_pin",
            Self::MissingPin => "missing_pin",
            Self::PinLockedOut => "pin_locked_out",
            Self::Forbidden => "forbidden",
            Self::OpenSensors { .. } => "open_sensor_refused",
            Self::InvalidTransition { .. } => "invalid_transition",
            Self::UnknownSensor(_) => "unknown_sensor",
            Self::MissingField(_) => "missing_field",
            Self::UnsupportedValue(_) => "unsupported_value",
            Self::InvalidPinHash(_) => "invalid_pin_hash",
            Self::Invalid(_) => "invalid_request",
        }
    }
}

impl From<PinError> for AlarmError {
    fn from(err: PinError) -> Self {
        Self::InvalidPin(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable_and_messages_do_not_carry_secrets() {
        assert_eq!(AlarmError::MissingPin.code(), "missing_pin");
        assert_eq!(AlarmError::PinLockedOut.code(), "pin_locked_out");
        let open = AlarmError::OpenSensors {
            sensors: "/security/front_door".to_owned(),
        };
        assert_eq!(open.code(), "open_sensor_refused");
        assert!(open.to_string().contains("front_door"));
    }

    #[test]
    fn a_pin_error_maps_to_the_stable_invalid_pin_code() {
        let err = AlarmError::from(PinError::TooShort);
        assert_eq!(err.code(), "invalid_pin");
        assert!(!err.to_string().contains("1234"));
    }
}
