//! Salted, stretched SHA-256 PIN verification with constant-time comparison.
//!
//! A PIN is never stored, serialized, formatted or logged. [`PinInput`] exists only while a
//! Request is being reduced, redacts itself in `Debug`, and overwrites its own bytes when it is
//! dropped. [`PinHash`] stores a per-slot salt and a stretched digest, and comparison goes
//! through [`subtle::ConstantTimeEq`] so a wrong PIN cannot be recovered by timing the number of
//! matching prefix bytes.
//!
//! The construction is deliberately simple and dependency-free: a domain-separated first hash
//! over `(salt, slot, PIN)` followed by [`DEFAULT_PIN_HASH_ROUNDS`] SHA-256 iterations. It is not
//! Argon2id (the workspace has no Argon2 crate) but it is a salted, stretched, constant-time
//! code verifier, never a plain or fast unsalted digest.
//!
//! This module is pure: no clock, no randomness, no I/O, no locks, no logging and no async.

use std::fmt;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Length of a per-user salt, in bytes.
pub const SALT_LEN: usize = 16;

/// Length of a PIN digest, in bytes.
pub const DIGEST_LEN: usize = 32;

/// Shortest accepted PIN, in bytes.
pub const MIN_PIN_LEN: usize = 4;

/// Longest accepted PIN, in bytes.
pub const MAX_PIN_LEN: usize = 32;

/// Default number of SHA-256 stretching rounds.
pub const DEFAULT_PIN_HASH_ROUNDS: u32 = 16_384;

/// Lowest stretching round count accepted by [`PinHash::validate`].
///
/// A lower count would make a stored hash cheaper to brute-force than the delay the reducer
/// already imposes, so configuration refuses it even though tests may derive faster hashes.
pub const MIN_PIN_HASH_ROUNDS: u32 = 4_096;

/// Highest stretching round count accepted by [`PinHash::validate`], bounding the work one
/// verification can perform.
pub const MAX_PIN_HASH_ROUNDS: u32 = 1_000_000;

/// Version tag written into every digest.
pub const PIN_HASH_VERSION: u8 = 1;

/// Errors produced while creating or validating a PIN or a PIN hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PinError {
    /// The PIN was empty.
    #[error("PIN must not be empty")]
    Empty,
    /// The PIN is shorter than [`MIN_PIN_LEN`].
    #[error("PIN is shorter than {MIN_PIN_LEN} characters")]
    TooShort,
    /// The PIN is longer than [`MAX_PIN_LEN`].
    #[error("PIN is longer than {MAX_PIN_LEN} characters")]
    TooLong,
    /// The PIN contains a non-printable or unsupported character.
    #[error("PIN contains an unsupported character")]
    UnsupportedCharacter,
    /// The PIN has leading or trailing whitespace.
    #[error("PIN must not start or end with whitespace")]
    Padded,
    /// A stored salt is all zeroes, which means it was never derived.
    #[error("PIN salt is missing")]
    MissingSalt,
    /// A stored digest is all zeroes, which means it was never derived.
    #[error("PIN digest is missing")]
    MissingDigest,
    /// The hash version is not the one this crate understands.
    #[error("unsupported PIN hash version")]
    UnsupportedVersion,
    /// The stretching round count is outside the accepted range.
    #[error("PIN hash rounds are outside the accepted range")]
    RoundsOutOfRange,
    /// A PIN hash was deserialized from something other than a string.
    #[error("PIN must be a string")]
    NotString,
}

/// Result alias for PIN helpers.
pub type PinResult<T> = Result<T, PinError>;

/// A plaintext PIN that is only alive for the duration of one reduction.
///
/// The type intentionally implements neither `Serialize` nor `Display`, and its `Debug` output
/// is redacted. Dropping it overwrites the backing bytes before releasing the allocation.
pub struct PinInput {
    bytes: Vec<u8>,
}

impl PinInput {
    /// Validates and takes ownership of `raw`.
    ///
    /// # Errors
    ///
    /// Returns a [`PinError`] when the value is empty, shorter than [`MIN_PIN_LEN`], longer than
    /// [`MAX_PIN_LEN`], padded, or contains a character outside ASCII letters, digits and
    /// `_- .`.
    pub fn new(raw: impl Into<String>) -> PinResult<Self> {
        let raw = raw.into();
        if raw.is_empty() {
            return Err(PinError::Empty);
        }
        if raw.len() < MIN_PIN_LEN {
            return Err(PinError::TooShort);
        }
        if raw.len() > MAX_PIN_LEN {
            return Err(PinError::TooLong);
        }
        if raw.trim() != raw {
            return Err(PinError::Padded);
        }
        if !raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return Err(PinError::UnsupportedCharacter);
        }
        Ok(Self {
            bytes: raw.into_bytes(),
        })
    }

    /// Returns the PIN bytes for hashing. Callers must not log or serialize them.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the PIN length in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns true only for an empty PIN, which [`PinInput::new`] never produces.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl Clone for PinInput {
    fn clone(&self) -> Self {
        Self {
            bytes: self.bytes.clone(),
        }
    }
}

impl Drop for PinInput {
    fn drop(&mut self) {
        self.bytes.fill(0);
        self.bytes.clear();
    }
}

impl fmt::Debug for PinInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PinInput([REDACTED])")
    }
}

struct PinVisitor;

impl Visitor<'_> for PinVisitor {
    type Value = PinInput;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a PIN string")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        PinInput::new(value.to_owned()).map_err(|err| E::custom(err.to_string()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        PinInput::new(value).map_err(|err| E::custom(err.to_string()))
    }
}

impl<'de> Deserialize<'de> for PinInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(PinVisitor)
    }
}

/// A salted, stretched SHA-256 digest for one user slot.
///
/// The salt and digest are public values because they must travel with configuration, but the
/// type redacts both in `Debug` so a diagnostic can never turn a stored verifier into a
/// credential dump.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct PinHash {
    version: u8,
    rounds: u32,
    salt: [u8; SALT_LEN],
    digest: [u8; DIGEST_LEN],
}

impl PinHash {
    /// Derives a hash with [`DEFAULT_PIN_HASH_ROUNDS`].
    ///
    /// # Errors
    ///
    /// Returns [`PinError::RoundsOutOfRange`] only if the constant itself is ever changed below
    /// [`MIN_PIN_HASH_ROUNDS`]; the PIN is validated by [`PinInput::new`] before this call.
    pub fn derive(pin: &PinInput, slot: u8, salt: [u8; SALT_LEN]) -> PinResult<Self> {
        Self::derive_with_rounds(pin, slot, salt, DEFAULT_PIN_HASH_ROUNDS)
    }

    /// Derives a hash with an explicit round count.
    ///
    /// # Errors
    ///
    /// Returns [`PinError::RoundsOutOfRange`] when `rounds` is outside
    /// [`MIN_PIN_HASH_ROUNDS`]`..=`[`MAX_PIN_HASH_ROUNDS`].
    pub fn derive_with_rounds(
        pin: &PinInput,
        slot: u8,
        salt: [u8; SALT_LEN],
        rounds: u32,
    ) -> PinResult<Self> {
        if !(MIN_PIN_HASH_ROUNDS..=MAX_PIN_HASH_ROUNDS).contains(&rounds) {
            return Err(PinError::RoundsOutOfRange);
        }
        Ok(Self {
            version: PIN_HASH_VERSION,
            rounds,
            salt,
            digest: stretch(pin, slot, salt, rounds),
        })
    }

    /// Returns true when `pin` is the code this hash was derived from for `slot`.
    ///
    /// The comparison is constant time with respect to the digest bytes. The method returns
    /// `false` for a structurally invalid stored hash rather than panicking.
    pub fn verify(&self, pin: &PinInput, slot: u8) -> bool {
        if self.validate().is_err() {
            return false;
        }
        let candidate = stretch(pin, slot, self.salt, self.rounds);
        self.digest
            .as_slice()
            .ct_eq(candidate.as_slice())
            .unwrap_u8()
            == 1
    }

    /// Validates the stored parameters before they are installed in a reducer.
    ///
    /// # Errors
    ///
    /// Returns a [`PinError`] for an unsupported version, an out-of-range round count, an
    /// all-zero salt or an all-zero digest.
    pub fn validate(&self) -> PinResult<()> {
        if self.version != PIN_HASH_VERSION {
            return Err(PinError::UnsupportedVersion);
        }
        if !(MIN_PIN_HASH_ROUNDS..=MAX_PIN_HASH_ROUNDS).contains(&self.rounds) {
            return Err(PinError::RoundsOutOfRange);
        }
        if self.salt.iter().all(|byte| *byte == 0) {
            return Err(PinError::MissingSalt);
        }
        if self.digest.iter().all(|byte| *byte == 0) {
            return Err(PinError::MissingDigest);
        }
        Ok(())
    }

    /// Returns the stretching round count, for diagnostics and configuration review.
    pub fn rounds(&self) -> u32 {
        self.rounds
    }
}

impl fmt::Debug for PinHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinHash")
            .field("version", &self.version)
            .field("rounds", &self.rounds)
            .field("salt", &"[REDACTED]")
            .field("digest", &"[REDACTED]")
            .finish()
    }
}

/// One domain-separated SHA-256 hash followed by `rounds` stretching iterations.
///
/// The slot is part of the first hash and every iteration, so moving a stored hash to another
/// user slot cannot accidentally authenticate the original code.
fn stretch(pin: &PinInput, slot: u8, salt: [u8; SALT_LEN], rounds: u32) -> [u8; DIGEST_LEN] {
    let mut first = Sha256::new();
    first.update(b"totem/alarm/pin/v1");
    first.update([PIN_HASH_VERSION]);
    first.update([slot]);
    first.update(salt);
    first.update((pin.len() as u16).to_be_bytes());
    first.update(pin.as_bytes());
    let mut digest = first.finalize();

    for round in 0..rounds {
        let mut next = Sha256::new();
        next.update(b"totem/alarm/pin/stretch/v1");
        next.update(digest);
        next.update(salt);
        next.update([slot]);
        next.update(round.to_be_bytes());
        digest = next.finalize();
    }

    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT: [u8; SALT_LEN] = [
        0x21, 0x42, 0x63, 0x84, 0xa5, 0xc6, 0xe7, 0x08, 0x19, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0x7f,
        0x90,
    ];
    const TEST_ROUNDS: u32 = MIN_PIN_HASH_ROUNDS;

    fn pin(value: &str) -> PinInput {
        PinInput::new(value).unwrap()
    }

    fn hash(value: &str, slot: u8) -> PinHash {
        PinHash::derive_with_rounds(&pin(value), slot, SALT, TEST_ROUNDS).unwrap()
    }

    #[test]
    fn a_correct_pin_verifies_for_its_own_slot_only() {
        let stored = hash("123456", 1);
        assert!(stored.verify(&pin("123456"), 1));
        assert!(!stored.verify(&pin("123456"), 2));
        assert!(!stored.verify(&pin("123457"), 1));
    }

    #[test]
    fn salt_and_rounds_change_the_digest() {
        let first = hash("123456", 1);
        let other_salt =
            PinHash::derive_with_rounds(&pin("123456"), 1, [9u8; SALT_LEN], TEST_ROUNDS).unwrap();
        let more_rounds =
            PinHash::derive_with_rounds(&pin("123456"), 1, SALT, TEST_ROUNDS * 2).unwrap();
        assert_ne!(first, other_salt);
        assert_ne!(first, more_rounds);
        assert!(other_salt.verify(&pin("123456"), 1));
        assert!(more_rounds.verify(&pin("123456"), 1));
    }

    #[test]
    fn a_pin_is_redacted_in_debug_and_never_serializable() {
        let secret = pin("987654");
        let rendered = format!("{secret:?}");
        assert_eq!(rendered, "PinInput([REDACTED])");
        assert!(!rendered.contains("987654"));
        let stored = hash("987654", 3);
        let rendered = format!("{stored:?}");
        assert!(rendered.contains("REDACTED"));
        assert!(!rendered.contains("987654"));
    }

    #[test]
    fn malformed_pins_are_rejected() {
        assert_eq!(PinInput::new("").unwrap_err(), PinError::Empty);
        assert_eq!(PinInput::new("123").unwrap_err(), PinError::TooShort);
        assert_eq!(
            PinInput::new("1".repeat(MAX_PIN_LEN + 1)).unwrap_err(),
            PinError::TooLong
        );
        assert_eq!(PinInput::new(" 1234").unwrap_err(), PinError::Padded);
        assert_eq!(
            PinInput::new("12 34").unwrap_err(),
            PinError::UnsupportedCharacter
        );
        assert!(PinInput::new("1234").is_ok());
        assert!(PinInput::new("12-34_ab").is_ok());
    }

    #[test]
    fn deserializing_a_pin_validates_it_and_redacts_it() {
        let parsed: PinInput = serde_json::from_str("\"4321\"").unwrap();
        assert_eq!(parsed.as_bytes(), b"4321");
        assert!(serde_json::from_str::<PinInput>("\"12\"").is_err());
        assert!(serde_json::from_str::<PinInput>("4321").is_err());
    }

    #[test]
    fn weak_or_unset_hashes_are_refused() {
        assert_eq!(
            PinHash::derive_with_rounds(
                &pin("1234"),
                1,
                SALT,
                MIN_PIN_HASH_ROUNDS.saturating_sub(1)
            )
            .unwrap_err(),
            PinError::RoundsOutOfRange
        );
        let mut stored = hash("1234", 1);
        stored.salt = [0u8; SALT_LEN];
        assert_eq!(stored.validate().unwrap_err(), PinError::MissingSalt);
        assert!(!stored.verify(&pin("1234"), 1));
        let mut stored = hash("1234", 1);
        stored.digest = [0u8; DIGEST_LEN];
        assert_eq!(stored.validate().unwrap_err(), PinError::MissingDigest);
        assert!(!stored.verify(&pin("1234"), 1));
    }
}
