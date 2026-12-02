//! Error type for the Helpers, Virtual Groups and Derived Sensors adapter.
//!
//! Every variant carries a stable machine-readable [`HelpersError::code`] so a failed
//! Request answers with a correlated `adapter.error@1` Response a Flow can branch on,
//! never with a panic or a silently ignored payload.

use thiserror::Error;
use totem_adapter_sdk::SdkError;

/// Result alias used throughout `totem-adapter-helpers`.
pub type HelpersResult<T> = Result<T, HelpersError>;

/// Everything that can go wrong while validating configuration or answering a Request.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum HelpersError {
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

    /// A helper path is not inside the adapter's `owned_prefix`.
    #[error("path '{path}' is outside the adapter owned prefix '{prefix}'")]
    OutsideOwnedPrefix {
        /// The offending path.
        path: String,
        /// The adapter's owned prefix.
        prefix: String,
    },

    /// Two helpers claim the same path.
    #[error("duplicate helper path '{0}'")]
    DuplicatePath(String),

    /// A display name is empty, too long, or contains control characters.
    #[error("invalid name: {0}")]
    InvalidName(String),

    /// A numeric value is `NaN` or infinite.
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

    /// An option is not part of a select helper's allowlist.
    #[error("option '{0}' is not one of the allowed options")]
    UnknownOption(String),

    /// A request asked for a transition the current state does not allow.
    #[error("invalid transition: {0}")]
    InvalidTransition(String),

    /// A virtual group graph contains a cycle, including a group containing itself.
    #[error("group cycle detected: {0}")]
    GroupCycle(String),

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

    /// A source schema or field is not one this adapter knows how to read.
    #[error("unsupported source: {0}")]
    UnsupportedSource(String),

    /// A request required a value the payload did not carry.
    #[error("{0}")]
    MissingValue(String),

    /// Anything else that is a rejected input rather than a bug.
    #[error("{0}")]
    Invalid(String),
}

impl HelpersError {
    /// Returns a stable machine-readable code for correlated `adapter.error@1` responses.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "invalid_config",
            Self::InvalidPath { .. } => "invalid_path",
            Self::OutsideOwnedPrefix { .. } => "outside_owned_prefix",
            Self::DuplicatePath(_) => "duplicate_path",
            Self::InvalidName(_) => "invalid_name",
            Self::NotFinite { .. } => "not_finite",
            Self::OutOfRange { .. } => "out_of_range",
            Self::UnknownOption(_) => "unknown_option",
            Self::InvalidTransition(_) => "invalid_transition",
            Self::GroupCycle(_) => "group_cycle",
            Self::TooMany { .. } => "too_many",
            Self::UnsupportedSource(_) => "unsupported_source",
            Self::MissingValue(_) => "missing_value",
            Self::Invalid(_) => "invalid_request",
        }
    }
}

impl From<HelpersError> for SdkError {
    fn from(err: HelpersError) -> Self {
        SdkError::handler(err.code(), err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable_and_messages_are_specific() {
        let err = HelpersError::OutOfRange {
            field: "value",
            value: 11.0,
            min: 0.0,
            max: 10.0,
        };
        assert_eq!(err.code(), "out_of_range");
        let rendered = err.to_string();
        assert!(rendered.contains("11"), "{rendered}");
        assert!(rendered.contains("0..=10"), "{rendered}");
    }

    #[test]
    fn converting_to_sdk_error_keeps_the_code() {
        let sdk: SdkError = HelpersError::UnknownOption("party".to_owned()).into();
        assert_eq!(sdk.error_code(), "unknown_option");
        assert!(sdk.to_string().contains("party"));
    }
}
