//! Error type for the virtual power and energy estimator.
//!
//! Every variant carries a stable machine-readable [`PowerCalcError::code`] so a rejected
//! configuration or a discarded reading can be logged and correlated without string parsing.
//! The pure core never panics on untrusted input: an implausible timestamp, a non-finite
//! wattage or an unknown device is an ordinary `Err` value.

use thiserror::Error;

/// Result alias used throughout `totem-adapter-powercalc`.
pub type PowerCalcResult<T> = Result<T, PowerCalcError>;

/// Everything that can go wrong while validating a configuration or folding an observation.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum PowerCalcError {
    /// The configuration is structurally invalid before the adapter ever starts.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// A configured path is not a valid absolute Totem path.
    #[error("invalid path '{path}': {reason}")]
    InvalidPath {
        /// The offending path exactly as configured.
        path: String,
        /// Why it was rejected.
        reason: String,
    },

    /// A device key is not a single valid path segment.
    #[error("invalid device key '{0}': must be one non-empty path segment")]
    InvalidKey(String),

    /// Two devices claim the same key.
    #[error("duplicate device key '{0}'")]
    DuplicateDevice(String),

    /// A group source names a device that does not exist.
    #[error("group source references unknown device '{0}'")]
    UnknownDevice(String),

    /// A device depends on itself, directly or through another group.
    #[error("device dependency cycle detected at '{0}'")]
    Cycle(String),

    /// A number is `NaN` or infinite.
    #[error("{field} must be a finite number")]
    NotFinite {
        /// Name of the offending field.
        field: &'static str,
    },

    /// A number falls outside its allowed range.
    #[error("{field} value {value} is outside the allowed range {min}..={max}")]
    OutOfRange {
        /// Name of the offending field.
        field: &'static str,
        /// The rejected value.
        value: f64,
        /// Inclusive lower bound.
        min: f64,
        /// Inclusive upper bound.
        max: f64,
    },

    /// An observation is dated outside the supported window.
    #[error("timestamp {at_ms} ms is outside the supported window")]
    TimestampOutOfRange {
        /// The rejected timestamp, in Unix milliseconds.
        at_ms: i64,
    },

    /// A bounded collection would exceed its hard cap.
    #[error("too many {what}: {actual} exceeds the maximum of {max}")]
    TooMany {
        /// What was being bounded.
        what: &'static str,
        /// How many were requested.
        actual: usize,
        /// The hard cap.
        max: usize,
    },

    /// A payload name is empty, too long, or contains control characters.
    #[error("invalid name: {0}")]
    InvalidName(String),
}

impl PowerCalcError {
    /// Returns a stable machine-readable code for logs and structured errors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "invalid_config",
            Self::InvalidPath { .. } => "invalid_path",
            Self::InvalidKey(_) => "invalid_key",
            Self::DuplicateDevice(_) => "duplicate_device",
            Self::UnknownDevice(_) => "unknown_device",
            Self::Cycle(_) => "dependency_cycle",
            Self::NotFinite { .. } => "not_finite",
            Self::OutOfRange { .. } => "out_of_range",
            Self::TimestampOutOfRange { .. } => "timestamp_out_of_range",
            Self::TooMany { .. } => "too_many",
            Self::InvalidName(_) => "invalid_name",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable_and_messages_are_specific() {
        let err = PowerCalcError::OutOfRange {
            field: "on_watts",
            value: -1.0,
            min: 0.0,
            max: 100_000.0,
        };
        assert_eq!(err.code(), "out_of_range");
        let rendered = err.to_string();
        assert!(rendered.contains("-1"), "{rendered}");
        assert!(rendered.contains("0..=100000"), "{rendered}");
    }

    #[test]
    fn a_timestamp_error_names_the_instant() {
        let err = PowerCalcError::TimestampOutOfRange { at_ms: 42 };
        assert_eq!(err.code(), "timestamp_out_of_range");
        assert!(err.to_string().contains("42"));
    }
}
