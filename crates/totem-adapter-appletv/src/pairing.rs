//! The pure pairing-credential vocabulary: a vault handle, never a credential.
//!
//! An Apple TV only accepts remote control from a client that has paired with it. Pairing itself
//! — the SRP exchange, the derived keys and the encrypted session that follows — is **not**
//! implemented here, and this module says so plainly: this adapter consumes a credential that
//! was established out of band and sealed in `totem-adapter-vault`, and it reaches that
//! credential only through its handle.
//!
//! That is the whole point of [`PairingHandle`]: configuration names a secret, the host injects
//! the bytes, and nothing in this crate — not the pure core, not the shell, not a log line —
//! ever holds raw pairing material. The handle is validated with the vault's own rules, so a
//! configuration that names something the vault would refuse is refused here first.
//!
//! # What this module does decide
//!
//! - whether a handle is one the vault can address ([`PairingHandle::parse`]);
//! - the reference a manifest declares for it ([`PairingHandle::reference`]);
//! - whether a device may be actuated at all ([`PairingState`]), which the codec turns into a
//!   refusal rather than an optimistic command.
//!
//! # Example
//!
//! ```
//! use totem_adapter_appletv::pairing::{PairingHandle, PairingState};
//!
//! let handle = PairingHandle::parse("appletv-living-room")?;
//! assert_eq!(handle.name(), "appletv-living-room");
//! assert!(handle.reference().ends_with("appletv-living-room"));
//!
//! assert_eq!(PairingState::from_report(false), PairingState::Unpaired);
//! assert!(!PairingState::Unpaired.may_actuate());
//! # Ok::<(), totem_adapter_appletv::pairing::PairingError>(())
//! ```

use totem_adapter_vault::secret::{
    is_valid_secret_name, normalize_secret_name, SECRET_SCHEME_PREFIX,
};

/// Longest handle accepted, in bytes.
///
/// This is the vault's own limit for a secret name, restated so a caller can check before
/// building a string.
pub const MAX_HANDLE_BYTES: usize = 128;

/// A validated reference to a pairing credential the vault holds.
///
/// The handle is a *name*, never the credential: constructing one neither reads nor copies any
/// secret material.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PairingHandle {
    name: String,
}

impl PairingHandle {
    /// Validates a handle.
    ///
    /// Both spellings the vault accepts are allowed: a bare secret name, and the same name behind
    /// the vault's secret-scheme prefix.
    ///
    /// # Errors
    ///
    /// [`PairingError::Empty`] for empty text, [`PairingError::TooLong`] for text longer than
    /// [`MAX_HANDLE_BYTES`], and [`PairingError::BadName`] for a name the vault would refuse.
    pub fn parse(raw: &str) -> Result<Self, PairingError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(PairingError::Empty);
        }
        if trimmed.len() > MAX_HANDLE_BYTES + SECRET_SCHEME_PREFIX.len() {
            return Err(PairingError::TooLong);
        }

        let name = normalize_secret_name(trimmed).map_err(|_| PairingError::BadName)?;
        if !is_valid_secret_name(name) {
            return Err(PairingError::BadName);
        }
        Ok(Self {
            name: name.to_owned(),
        })
    }

    /// The bare secret name, as the vault stores it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The reference a manifest declares for this handle.
    ///
    /// The prefix comes from the vault crate, so this crate never spells the scheme itself.
    #[must_use]
    pub fn reference(&self) -> String {
        format!("{SECRET_SCHEME_PREFIX}{}", self.name)
    }
}

/// Whether a device may be actuated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PairingState {
    /// No usable credential: nothing may be sent to the device.
    #[default]
    Unpaired,
    /// The device accepts this client's credential.
    Paired,
}

impl PairingState {
    /// The word this state is reported as.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unpaired => "unpaired",
            Self::Paired => "paired",
        }
    }

    /// Reads a state out of what a device reported.
    #[must_use]
    pub const fn from_report(paired: bool) -> Self {
        if paired {
            Self::Paired
        } else {
            Self::Unpaired
        }
    }

    /// Whether a command may be sent to a device in this state.
    #[must_use]
    pub const fn may_actuate(self) -> bool {
        matches!(self, Self::Paired)
    }
}

/// Everything that can make a pairing handle unusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingError {
    /// The handle is empty.
    Empty,
    /// The handle is longer than [`MAX_HANDLE_BYTES`] plus the scheme prefix.
    TooLong,
    /// The handle is not a name the vault would accept.
    BadName,
}

impl std::fmt::Display for PairingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("pairing handle must not be empty"),
            Self::TooLong => write!(f, "pairing handle must be at most {MAX_HANDLE_BYTES} bytes"),
            Self::BadName => f.write_str(
                "pairing handle must be a secret name of ASCII alphanumerics, '.', '_' and '-'",
            ),
        }
    }
}

impl std::error::Error for PairingError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_name_and_a_prefixed_reference_both_parse_to_the_same_handle() {
        let bare = PairingHandle::parse("appletv-living-room").expect("bare name");
        let prefixed = PairingHandle::parse(&format!("{SECRET_SCHEME_PREFIX}appletv-living-room"))
            .expect("prefixed name");
        assert_eq!(bare, prefixed);
        assert_eq!(bare.name(), "appletv-living-room");
    }

    #[test]
    fn a_reference_is_the_name_behind_the_vault_scheme() {
        let handle = PairingHandle::parse("appletv.1_a-b").expect("handle");
        assert_eq!(
            handle.reference(),
            format!("{SECRET_SCHEME_PREFIX}appletv.1_a-b")
        );
        assert!(handle.reference().starts_with(SECRET_SCHEME_PREFIX));
        assert!(handle.reference().ends_with(handle.name()));
    }

    #[test]
    fn surrounding_whitespace_is_ignored() {
        assert_eq!(
            PairingHandle::parse("  appletv-1  ")
                .expect("handle")
                .name(),
            "appletv-1"
        );
    }

    #[test]
    fn an_unusable_handle_is_refused() {
        assert_eq!(PairingHandle::parse(""), Err(PairingError::Empty));
        assert_eq!(PairingHandle::parse("   "), Err(PairingError::Empty));
        for bad in [
            "apple tv",
            "apple/tv",
            "apple:tv",
            "../etc",
            "apple tv\n",
            &"a".repeat(MAX_HANDLE_BYTES + 1),
        ] {
            assert_eq!(
                PairingHandle::parse(bad),
                Err(PairingError::BadName),
                "{bad:?}"
            );
        }
        assert_eq!(
            PairingHandle::parse(&format!(
                "{SECRET_SCHEME_PREFIX}{}",
                "a".repeat(MAX_HANDLE_BYTES + 1)
            )),
            Err(PairingError::TooLong)
        );
    }

    #[test]
    fn a_handle_is_a_name_and_never_material() {
        let handle = PairingHandle::parse("appletv-1").expect("handle");
        // The debug form carries the name and nothing else, so a log line can never leak a
        // credential through this type.
        let rendered = format!("{handle:?}");
        assert!(rendered.contains("appletv-1"), "{rendered}");
        assert!(!rendered.contains(SECRET_SCHEME_PREFIX), "{rendered}");
    }

    #[test]
    fn pairing_state_gates_actuation() {
        assert_eq!(PairingState::default(), PairingState::Unpaired);
        assert!(!PairingState::Unpaired.may_actuate());
        assert!(PairingState::Paired.may_actuate());
        assert_eq!(PairingState::from_report(true), PairingState::Paired);
        assert_eq!(PairingState::from_report(false), PairingState::Unpaired);
        assert_eq!(PairingState::Paired.as_str(), "paired");
        assert_eq!(PairingState::Unpaired.as_str(), "unpaired");
    }

    #[test]
    fn errors_describe_themselves() {
        for error in [
            PairingError::Empty,
            PairingError::TooLong,
            PairingError::BadName,
        ] {
            assert!(!error.to_string().is_empty(), "{error:?}");
        }
    }
}
