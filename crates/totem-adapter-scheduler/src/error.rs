//! The single error type shared by the pure calendar engine and the host shell.
//!
//! Every variant carries only owned strings and small numbers: the engine never boxes an error,
//! never captures a backtrace and never reaches an effectful type. The shell converts a
//! [`SchedulerError`] into a correlated `adapter.error@1` response or a startup failure.

use std::fmt;

/// A configuration, validation or command error produced by the scheduler engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchedulerError {
    /// The adapter name is empty, too long or contains unsupported characters.
    InvalidAdapterName(String),
    /// A display name is empty, too long or contains control characters.
    InvalidName {
        /// Which field carried the name (`schedule`, `slot`, `collection`, ...).
        field: &'static str,
        /// A human-readable reason.
        reason: String,
    },
    /// A Totem path is not absolute or contains an unsupported segment.
    InvalidPath {
        /// The offending path.
        path: String,
        /// A human-readable reason.
        reason: String,
    },
    /// A schema tag does not follow Totem's `family@major` shape.
    InvalidSchema {
        /// The offending schema tag.
        schema: String,
        /// A human-readable reason.
        reason: String,
    },
    /// Two configured items claim the same identity.
    Duplicate {
        /// Which collection the duplicate appeared in.
        field: &'static str,
        /// The duplicated value.
        value: String,
    },
    /// A bounded collection exceeded its hard cap.
    TooMany {
        /// Which collection overflowed.
        field: &'static str,
        /// How many items were supplied.
        count: usize,
        /// The hard cap.
        max: usize,
    },
    /// A numeric or temporal value fell outside its permitted range.
    OutOfRange {
        /// Which field carried the value.
        field: &'static str,
        /// A human-readable reason.
        reason: String,
    },
    /// A schedule command named an unknown slot, or carried an unusable action.
    InvalidCommand(String),
    /// The configuration as a whole is inconsistent (for example a path outside the owned
    /// prefix, or two Things claiming the same path).
    InvalidConfig(String),
}

impl fmt::Display for SchedulerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAdapterName(name) => {
                write!(formatter, "invalid adapter name {name:?}")
            }
            Self::InvalidName { field, reason } => {
                write!(formatter, "invalid {field} name: {reason}")
            }
            Self::InvalidPath { path, reason } => {
                write!(formatter, "invalid path {path:?}: {reason}")
            }
            Self::InvalidSchema { schema, reason } => {
                write!(formatter, "invalid schema {schema:?}: {reason}")
            }
            Self::Duplicate { field, value } => {
                write!(formatter, "duplicate {field} {value:?}")
            }
            Self::TooMany { field, count, max } => {
                write!(
                    formatter,
                    "too many {field}: {count} supplied, the cap is {max}"
                )
            }
            Self::OutOfRange { field, reason } => {
                write!(formatter, "{field} is out of range: {reason}")
            }
            Self::InvalidCommand(reason) => {
                write!(formatter, "invalid schedule command: {reason}")
            }
            Self::InvalidConfig(reason) => {
                write!(formatter, "invalid scheduler configuration: {reason}")
            }
        }
    }
}

impl std::error::Error for SchedulerError {}
