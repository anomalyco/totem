//! The single error type of the algebra.
//!
//! Every adapter reduces the messy outside world to one of these variants. There is no
//! I/O here: a failure is a value the host can route, log or turn into an event.

use thiserror::Error;

use super::types::ThingKey;

/// Everything that can go wrong while *describing* work, never while doing it.
///
/// The variants split along the pure boundary:
///
/// - construction of validated identifiers
///   ([`InvalidKey`](AlgebraError::InvalidKey), [`InvalidSchemaTag`](AlgebraError::InvalidSchemaTag)),
/// - construction or checking of an egress request ([`InvalidHttpSpec`](AlgebraError::InvalidHttpSpec)),
/// - turning bytes into values ([`Decode`](AlgebraError::Decode)) and values into bytes
///   ([`Encode`](AlgebraError::Encode)),
/// - commands the adapter cannot express ([`UnsupportedCommand`](AlgebraError::UnsupportedCommand)),
/// - responses outside the contract ([`UnexpectedStatus`](AlgebraError::UnexpectedStatus)),
/// - and references to things the adapter does not own ([`UnknownThing`](AlgebraError::UnknownThing)).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AlgebraError {
    /// A [`ThingKey`] failed validation.
    #[error("invalid thing key {key:?}: {reason}")]
    InvalidKey {
        /// The rejected raw text, exactly as supplied.
        key: String,
        /// Why it was rejected.
        reason: String,
    },

    /// A schema tag failed validation.
    #[error("invalid schema tag {tag:?}: {reason}")]
    InvalidSchemaTag {
        /// The rejected raw text, exactly as supplied.
        tag: String,
        /// Why it was rejected.
        reason: String,
    },

    /// An [`HttpSpec`](super::HttpSpec) is not safe to hand to the egress broker.
    #[error("invalid http spec: {reason}")]
    InvalidHttpSpec {
        /// Which rule was broken.
        reason: String,
    },

    /// Bytes could not be turned into the expected value.
    #[error("decode failed: {message}")]
    Decode {
        /// Human readable cause, usually the underlying parser message.
        message: String,
    },

    /// A value could not be turned into bytes.
    #[error("encode failed: {message}")]
    Encode {
        /// Human readable cause, usually the underlying serializer message.
        message: String,
    },

    /// The adapter cannot express this command.
    #[error("unsupported command: {message}")]
    UnsupportedCommand {
        /// Why the command cannot be expressed.
        message: String,
    },

    /// A response arrived with a status the adapter does not accept.
    #[error("unexpected status {status}: {message}")]
    UnexpectedStatus {
        /// The HTTP status that came back.
        status: u16,
        /// Context about which request produced it.
        message: String,
    },

    /// A command referenced a thing this adapter does not own.
    #[error("unknown thing: {key}")]
    UnknownThing {
        /// The key that was not recognised.
        key: ThingKey,
    },
}
