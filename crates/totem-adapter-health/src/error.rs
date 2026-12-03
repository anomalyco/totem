//! Error type for the smart-home health adapter.
//!
//! Every fallible operation returns [`HealthResult`]. Configuration errors become
//! `SdkError::Validation` through the adapter builder; Request errors become a correlated
//! `adapter.error@1` Response carrying the stable [`HealthError::code`], never a panic.

use totem_adapter_sdk::SdkError;

/// Result alias used throughout `totem-adapter-health`.
pub type HealthResult<T> = Result<T, HealthError>;

/// Every failure the health adapter can report.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum HealthError {
    /// The configuration is structurally invalid before the adapter starts.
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

    /// A display name is empty, too long, or contains control characters.
    #[error("invalid name: {0}")]
    InvalidName(String),

    /// A numeric value is not finite.
    #[error("{field} must be a finite number")]
    NotFinite {
        /// Name of the offending field.
        field: &'static str,
    },

    /// A numeric value falls outside its configured bounds.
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

    /// Two entries claim the same path or identifier.
    #[error("duplicate {what}: '{value}'")]
    Duplicate {
        /// What was duplicated (`battery path`, `flow id`, ...).
        what: &'static str,
        /// The duplicate value.
        value: String,
    },

    /// A battery reading was not a usable percentage.
    #[error("invalid battery reading for '{path}': {reason}")]
    InvalidReading {
        /// Path the reading arrived on.
        path: String,
        /// Why the reading was refused.
        reason: String,
    },

    /// A replacement request named a battery this adapter has never observed or configured.
    #[error("unknown battery '{0}'")]
    UnknownBattery(String),

    /// A request payload was structurally unusable.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
}

impl HealthError {
    /// Stable machine-readable code used for `adapter.error@1` responses.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "invalid_config",
            Self::InvalidPath { .. } => "invalid_path",
            Self::InvalidName(_) => "invalid_name",
            Self::NotFinite { .. } => "not_finite",
            Self::OutOfRange { .. } => "out_of_range",
            Self::TooMany { .. } => "too_many",
            Self::Duplicate { .. } => "duplicate",
            Self::InvalidReading { .. } => "invalid_reading",
            Self::UnknownBattery(_) => "unknown_battery",
            Self::InvalidRequest(_) => "invalid_request",
        }
    }
}

impl From<HealthError> for SdkError {
    fn from(err: HealthError) -> Self {
        SdkError::handler(err.code(), err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable_and_messages_specific() {
        let err = HealthError::OutOfRange {
            field: "low_battery_percent",
            value: 101.0,
            min: 0.0,
            max: 100.0,
        };
        assert_eq!(err.code(), "out_of_range");
        assert!(err.to_string().contains("101"));

        let sdk: SdkError = HealthError::UnknownBattery("/home/x".to_owned()).into();
        assert_eq!(sdk.error_code(), "unknown_battery");
    }
}
