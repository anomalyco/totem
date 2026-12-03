//! Pure credential codec: what a sealed secret means, and nothing else.
//!
//! This module holds no secret. It parses one — a value the host resolved from
//! `totem-adapter-vault` — into the shape a device expects, and it redacts every rendering of
//! the result. The shell calls it; the reducer never sees its output.
//!
//! # Accepted sealed shapes
//!
//! | Sealed value | Read as |
//! | --- | --- |
//! | `{"token": "…"}` | a bearer token |
//! | `{"username": "…", "password": "…"}` | a username and password |
//! | `user:password` | a username and password |
//! | any other non-empty text | a bearer token |
//!
//! A JSON document that does not carry the fields the requested kind needs is refused rather
//! than half-read, so a misconfigured secret fails closed with a clear error instead of
//! silently authenticating as nobody.

use std::fmt;

/// How a credential is presented to a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialKind {
    /// A bearer token, sent as `Authorization: Bearer …` (Frigate).
    BearerToken,
    /// A username and password, exchanged for a session token (Reolink).
    UserPassword,
}

impl CredentialKind {
    /// A stable lowercase name, used in diagnostics.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BearerToken => "bearer_token",
            Self::UserPassword => "user_password",
        }
    }
}

impl fmt::Display for CredentialKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Longest sealed secret this module will read, in bytes.
pub const MAX_SEALED_SECRET_BYTES: usize = 8 * 1024;

/// Longest single credential field accepted, in bytes.
pub const MAX_CREDENTIAL_FIELD_BYTES: usize = 512;

/// A resolved credential.
///
/// Every rendering redacts the values, so a `Debug` in a log line or an error can never leak
/// one.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedSecret {
    /// The bearer token, when the credential is one.
    pub token: Option<String>,
    /// The username, when the credential is a pair.
    pub username: Option<String>,
    /// The password, when the credential is a pair.
    pub password: Option<String>,
}

impl ResolvedSecret {
    /// Builds a bearer-token credential.
    #[must_use]
    pub fn token(token: impl Into<String>) -> Self {
        Self {
            token: Some(token.into()),
            username: None,
            password: None,
        }
    }

    /// Builds a username-and-password credential.
    #[must_use]
    pub fn user_password(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            token: None,
            username: Some(username.into()),
            password: Some(password.into()),
        }
    }

    /// Whether this credential carries anything at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.token.is_none() && self.username.is_none() && self.password.is_none()
    }
}

impl fmt::Debug for ResolvedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResolvedSecret")
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("username", &self.username.as_ref().map(|_| "<redacted>"))
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

fn bounded_field(value: &str) -> Option<String> {
    if value.is_empty() || value.len() > MAX_CREDENTIAL_FIELD_BYTES {
        return None;
    }
    if value.bytes().any(|byte| byte.is_ascii_control()) {
        return None;
    }
    Some(value.to_string())
}

/// Reads one sealed secret as `kind`.
///
/// Returns `None` when the value is empty, too long, carries a control character, or does not
/// carry the fields `kind` needs. The refusal never echoes the value.
#[must_use]
pub fn parse_sealed_secret(raw: &str, kind: CredentialKind) -> Option<ResolvedSecret> {
    if raw.is_empty() || raw.len() > MAX_SEALED_SECRET_BYTES {
        return None;
    }
    if raw.bytes().any(|byte| byte == 0) {
        return None;
    }
    let trimmed = raw.trim();

    if let Ok(document) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let object = document.as_object()?;
        match kind {
            CredentialKind::BearerToken => {
                let token = bounded_field(object.get("token")?.as_str()?)?;
                return Some(ResolvedSecret::token(token));
            }
            CredentialKind::UserPassword => {
                let username = bounded_field(object.get("username")?.as_str()?)?;
                let password = bounded_field(object.get("password")?.as_str()?)?;
                return Some(ResolvedSecret::user_password(username, password));
            }
        }
    }

    match kind {
        CredentialKind::UserPassword => {
            let (username, password) = trimmed.split_once(':')?;
            Some(ResolvedSecret::user_password(
                bounded_field(username)?,
                bounded_field(password)?,
            ))
        }
        CredentialKind::BearerToken => Some(ResolvedSecret::token(bounded_field(trimmed)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_token_from_json_and_from_bare_text() {
        let from_json = parse_sealed_secret(r#"{"token":"abc"}"#, CredentialKind::BearerToken)
            .expect("token");
        assert_eq!(from_json.token.as_deref(), Some("abc"));

        let bare = parse_sealed_secret("abc", CredentialKind::BearerToken).expect("token");
        assert_eq!(bare.token.as_deref(), Some("abc"));
        assert!(bare.username.is_none());
    }

    #[test]
    fn reads_a_pair_from_json_and_from_a_colon_form() {
        let from_json = parse_sealed_secret(
            r#"{"username":"admin","password":"pw"}"#,
            CredentialKind::UserPassword,
        )
        .expect("pair");
        assert_eq!(from_json.username.as_deref(), Some("admin"));
        assert_eq!(from_json.password.as_deref(), Some("pw"));

        let colon = parse_sealed_secret("admin:pw", CredentialKind::UserPassword).expect("pair");
        assert_eq!(colon.username.as_deref(), Some("admin"));
        assert_eq!(colon.password.as_deref(), Some("pw"));
    }

    #[test]
    fn a_secret_that_does_not_match_the_kind_is_refused() {
        assert_eq!(
            parse_sealed_secret(r#"{"username":"admin"}"#, CredentialKind::UserPassword),
            None
        );
        assert_eq!(
            parse_sealed_secret(r#"{"password":"pw"}"#, CredentialKind::UserPassword),
            None
        );
        assert_eq!(
            parse_sealed_secret(r#"{"username":"a","password":"b"}"#, CredentialKind::BearerToken),
            None
        );
        assert_eq!(parse_sealed_secret("no-colon", CredentialKind::UserPassword), None);
        assert_eq!(parse_sealed_secret("", CredentialKind::BearerToken), None);
        assert_eq!(parse_sealed_secret(":pw", CredentialKind::UserPassword), None);
    }

    #[test]
    fn a_control_character_or_an_oversized_field_is_refused() {
        assert_eq!(
            parse_sealed_secret("tok\nen", CredentialKind::BearerToken),
            None
        );
        let huge = "t".repeat(MAX_CREDENTIAL_FIELD_BYTES + 1);
        assert_eq!(
            parse_sealed_secret(&huge, CredentialKind::BearerToken),
            None
        );
        let sealed = "t".repeat(MAX_SEALED_SECRET_BYTES + 1);
        assert_eq!(
            parse_sealed_secret(&sealed, CredentialKind::BearerToken),
            None
        );
    }

    #[test]
    fn no_rendering_of_a_resolved_secret_carries_its_value() {
        let secret = ResolvedSecret::user_password("admin", "correct horse");
        let rendered = format!("{secret:?}");
        assert!(!rendered.contains("admin"));
        assert!(!rendered.contains("correct horse"));
        assert!(rendered.contains("<redacted>"));

        let token = ResolvedSecret::token("abc123");
        assert!(!format!("{token:?}").contains("abc123"));
    }

    #[test]
    fn an_empty_credential_is_recognised() {
        let empty = ResolvedSecret {
            token: None,
            username: None,
            password: None,
        };
        assert!(empty.is_empty());
        assert!(!ResolvedSecret::token("x").is_empty());
    }
}
