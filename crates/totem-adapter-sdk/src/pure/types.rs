//! Validated identifiers and the delta vocabulary adapters speak.
//!
//! Two identifiers exist, and they are deliberately the only ones:
//!
//! - [`ThingKey`]: *where* a thing lives, relative to an adapter's owned prefix.
//! - [`SchemaTag`]: *what* a payload is, versioned by major revision.
//!
//! Both are validated at construction, so once a value exists the rest of the algebra can
//! trust it. Deserialization goes through the same validation (`#[serde(try_from)]`), so a
//! wire message can never smuggle in an unvalidated key.

use serde::{Deserialize, Serialize};

use super::error::AlgebraError;

/// Bytes allowed inside a single path segment of a [`ThingKey`].
#[inline]
fn is_segment_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

/// Bytes allowed inside the name half of a [`SchemaTag`], after the first character.
#[inline]
fn is_schema_name_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
}

/// A thing address relative to an adapter's owned prefix.
///
/// `"unit-1"` names a directly owned thing; `"zones/unit-1"` names a nested one. The key is a
/// *relative* path: it never starts with `/`, never contains `""`, `.` or `..` segments, and
/// every segment is limited to ASCII alphanumerics plus `.`, `_` and `-`.
///
/// The key is the adapter's own vocabulary. It carries no meaning to the core, which is why
/// it is safe for any adapter to pick any names it likes.
///
/// ```
/// use totem_adapter_sdk::ThingKey;
///
/// let key = ThingKey::new("zones/unit-1").expect("valid key");
/// assert_eq!(key.as_str(), "zones/unit-1");
/// assert_eq!(key.segments(), vec!["zones", "unit-1"]);
///
/// assert!(ThingKey::new("../etc/passwd").is_err());
/// assert!(ThingKey::new("/absolute").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ThingKey(String);

impl ThingKey {
    /// Validates `raw` and wraps it.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::InvalidKey`] when the text is empty, has a leading or trailing `/`,
    /// has an empty, `.` or `..` segment, or contains a byte outside ASCII alphanumerics,
    /// `.`, `_`, `-` and the `/` separator.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, AlgebraError> {
        let raw = raw.as_ref();

        if raw.is_empty() {
            return Err(invalid_key(raw, "key must not be empty"));
        }
        if raw.starts_with('/') {
            return Err(invalid_key(raw, "key must not start with '/'"));
        }
        if raw.ends_with('/') {
            return Err(invalid_key(raw, "key must not end with '/'"));
        }

        for segment in raw.split('/') {
            if segment.is_empty() {
                return Err(invalid_key(raw, "key must not contain empty segments"));
            }
            if segment == "." || segment == ".." {
                return Err(invalid_key(
                    raw,
                    "key must not contain '.' or '..' segments",
                ));
            }
            if !segment.bytes().all(is_segment_byte) {
                return Err(invalid_key(
                    raw,
                    "segments may only contain ASCII alphanumerics, '.', '_' and '-'",
                ));
            }
        }

        Ok(Self(raw.to_owned()))
    }

    /// The validated text, exactly as supplied.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The `/`-separated segments. Always non-empty, never empty themselves.
    #[must_use]
    pub fn segments(&self) -> Vec<&str> {
        self.0.split('/').collect()
    }

    /// The number of segments in the key.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.0.split('/').count()
    }
}

fn invalid_key(raw: &str, reason: &str) -> AlgebraError {
    AlgebraError::InvalidKey {
        key: raw.to_owned(),
        reason: reason.to_owned(),
    }
}

impl core::fmt::Display for ThingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for ThingKey {
    type Error = AlgebraError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::new(raw)
    }
}

impl TryFrom<&str> for ThingKey {
    type Error = AlgebraError;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        Self::new(raw)
    }
}

impl From<ThingKey> for String {
    fn from(key: ThingKey) -> Self {
        key.0
    }
}

/// A versioned schema name: `name@major`.
///
/// The name is a stable identifier (`"reading"`, `"clock.tick"`), the major revision is the
/// compatibility boundary. Only the major number travels in the tag; adding optional fields
/// is a compatible change and does not bump it.
///
/// Rules: exactly one `@`; the name starts with an ASCII lowercase letter and continues with
/// ASCII lowercase letters, digits, `.`, `_` or `-`; the major is a `u32` integer `>= 1`
/// written without leading zeros (matching the core schema grammar).
///
/// ```
/// use totem_adapter_sdk::SchemaTag;
///
/// assert_eq!(SchemaTag::new("reading@1").unwrap().as_str(), "reading@1");
/// assert_eq!(SchemaTag::new("clock.tick@12").unwrap().as_str(), "clock.tick@12");
///
/// assert!(SchemaTag::new("reading").is_err());
/// assert!(SchemaTag::new("Reading@1").is_err());
/// assert!(SchemaTag::new("reading@01").is_err());
/// assert!(SchemaTag::new("reading@0").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SchemaTag(String);

impl SchemaTag {
    /// Validates `raw` and wraps it.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::InvalidSchemaTag`] when the tag has zero or several `@`, an empty or
    /// malformed name, or a major version that is not a positive integer with no leading
    /// zeros.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, AlgebraError> {
        let raw = raw.as_ref();

        let mut parts = raw.split('@');
        let name = parts.next().unwrap_or_default();
        let major = match parts.next() {
            Some(major) => major,
            None => return Err(invalid_tag(raw, "schema tag must be 'name@major'")),
        };
        if parts.next().is_some() {
            return Err(invalid_tag(raw, "schema tag must contain exactly one '@'"));
        }

        let mut name_bytes = name.bytes();
        match name_bytes.next() {
            Some(first) if first.is_ascii_lowercase() => {}
            Some(_) => {
                return Err(invalid_tag(
                    raw,
                    "schema name must start with an ASCII lowercase letter",
                ));
            }
            None => return Err(invalid_tag(raw, "schema name must not be empty")),
        }
        if !name_bytes.all(is_schema_name_byte) {
            return Err(invalid_tag(
                raw,
                "schema name may only contain ASCII lowercase letters, digits, '.', '_' and '-'",
            ));
        }

        if major.is_empty() {
            return Err(invalid_tag(raw, "major version must not be empty"));
        }
        if !major.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_tag(raw, "major version must be a decimal integer"));
        }
        if major.starts_with('0') {
            return Err(invalid_tag(
                raw,
                "major version must not have leading zeros",
            ));
        }
        // `major` is non-empty, all digits and does not start with '0', so a successful u32
        // parse is necessarily >= 1 and matches the core schema grammar.
        if major.parse::<u32>().is_err() {
            return Err(invalid_tag(raw, "major version is out of range"));
        }

        Ok(Self(raw.to_owned()))
    }

    /// The validated text, exactly as supplied (`name@major`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name half, without the `@major` suffix.
    #[must_use]
    pub fn name(&self) -> &str {
        self.0.split('@').next().unwrap_or_default()
    }

    /// The major revision.
    #[must_use]
    pub fn major(&self) -> u32 {
        self.0
            .split('@')
            .nth(1)
            .and_then(|major| major.parse().ok())
            .unwrap_or(1)
    }
}

fn invalid_tag(raw: &str, reason: &str) -> AlgebraError {
    AlgebraError::InvalidSchemaTag {
        tag: raw.to_owned(),
        reason: reason.to_owned(),
    }
}

impl core::fmt::Display for SchemaTag {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for SchemaTag {
    type Error = AlgebraError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::new(raw)
    }
}

impl TryFrom<&str> for SchemaTag {
    type Error = AlgebraError;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        Self::new(raw)
    }
}

impl From<SchemaTag> for String {
    fn from(tag: SchemaTag) -> Self {
        tag.0
    }
}

/// One pure change an adapter asks the host to apply.
///
/// Deltas are values, not actions: an adapter returns them and the host decides what to do.
/// That is what makes an adapter testable without a bus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ThingDelta {
    /// Create or replace a thing's state, and its advertised schemas.
    Upsert {
        /// Which thing.
        key: ThingKey,
        /// The schemas this thing currently advertises.
        schemas: Vec<SchemaTag>,
        /// The complete state, as JSON.
        state: serde_json::Value,
    },
    /// Drop a thing this adapter no longer owns.
    Remove {
        /// Which thing.
        key: ThingKey,
    },
    /// Report an event that is not a state change (a press, a transition, a tick).
    Emit {
        /// Which thing the event is about.
        key: ThingKey,
        /// The schema of the payload.
        schema: SchemaTag,
        /// The payload, as JSON.
        payload: serde_json::Value,
    },
}

impl ThingDelta {
    /// The thing this delta refers to.
    #[must_use]
    pub fn key(&self) -> &ThingKey {
        match self {
            Self::Upsert { key, .. } | Self::Remove { key } | Self::Emit { key, .. } => key,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AlgebraError, SchemaTag, ThingDelta, ThingKey};

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("test key should be valid")
    }

    fn tag(raw: &str) -> SchemaTag {
        SchemaTag::new(raw).expect("test tag should be valid")
    }

    #[test]
    fn thing_key_accepts_relative_paths() {
        for raw in [
            "bay-1",
            "doors/bay-1",
            "a",
            "0",
            "a.b_c-d",
            "a/b/c/d",
            "upper/CASE-9",
            "trailing.dot",
        ] {
            let parsed = key(raw);
            assert_eq!(parsed.as_str(), raw, "round-trips {raw}");
        }
    }

    #[test]
    fn thing_key_segments_are_split() {
        assert_eq!(key("doors/bay-1").segments(), vec!["doors", "bay-1"]);
        assert_eq!(key("bay-1").segments(), vec!["bay-1"]);
        assert_eq!(key("a/b/c").depth(), 3);
        assert_eq!(key("a").depth(), 1);
    }

    #[test]
    fn thing_key_rejects_empty() {
        let err = ThingKey::new("").unwrap_err();
        assert!(matches!(err, AlgebraError::InvalidKey { .. }));
    }

    #[test]
    fn thing_key_rejects_leading_and_trailing_slash() {
        assert!(ThingKey::new("/bay-1").is_err());
        assert!(ThingKey::new("bay-1/").is_err());
        assert!(ThingKey::new("/").is_err());
    }

    #[test]
    fn thing_key_rejects_empty_segments() {
        assert!(ThingKey::new("doors//bay-1").is_err());
        assert!(ThingKey::new("a//b").is_err());
    }

    #[test]
    fn thing_key_rejects_traversal_segments() {
        assert!(ThingKey::new("..").is_err());
        assert!(ThingKey::new(".").is_err());
        assert!(ThingKey::new("../etc").is_err());
        assert!(ThingKey::new("doors/../admin").is_err());
        assert!(ThingKey::new("doors/..").is_err());
        assert!(ThingKey::new("./doors").is_err());
    }

    #[test]
    fn thing_key_rejects_special_characters() {
        for raw in [
            "bay 1",
            "bay%201",
            "doors/bay-1?x=1",
            "doors/bay-1#frag",
            "bay:1",
            "bay@1",
            "bay\\1",
            "café",
            "bay\u{0}",
            "bay\n",
            "doors/*",
            "doors/[0]",
        ] {
            assert!(ThingKey::new(raw).is_err(), "{raw:?} should be rejected");
        }
    }

    #[test]
    fn thing_key_display_and_conversions() {
        let parsed = key("doors/bay-1");
        assert_eq!(parsed.to_string(), "doors/bay-1");

        let as_string: String = parsed.clone().into();
        assert_eq!(as_string, "doors/bay-1");

        assert_eq!(ThingKey::try_from("doors/bay-1").unwrap(), parsed);
        assert_eq!(
            ThingKey::try_from(String::from("doors/bay-1")).unwrap(),
            parsed
        );
        assert!(ThingKey::try_from(String::from("../x")).is_err());
    }

    #[test]
    fn thing_key_serde_validates_on_the_way_in() {
        let parsed = key("doors/bay-1");
        let json = serde_json::to_string(&parsed).unwrap();
        assert_eq!(json, r#""doors/bay-1""#);
        assert_eq!(serde_json::from_str::<ThingKey>(&json).unwrap(), parsed);

        assert!(serde_json::from_str::<ThingKey>(r#""../escape""#).is_err());
        assert!(serde_json::from_str::<ThingKey>(r#""""#).is_err());
        assert!(serde_json::from_str::<ThingKey>(r#""/rooted""#).is_err());
    }

    #[test]
    fn thing_key_is_ordered_and_hashable() {
        use std::collections::HashSet;

        let mut keys = vec![key("b"), key("a"), key("a/b")];
        keys.sort();
        assert_eq!(
            keys.iter().map(ThingKey::as_str).collect::<Vec<_>>(),
            vec!["a", "a/b", "b"]
        );

        let unique: HashSet<ThingKey> = keys.into_iter().collect();
        assert_eq!(unique.len(), 3);
    }

    #[test]
    fn schema_tag_accepts_versioned_names() {
        for raw in [
            "cover@1",
            "clock.tick@1",
            "a@1",
            "sun.transition@12",
            "x_y-z@7",
        ] {
            assert_eq!(tag(raw).as_str(), raw);
        }
    }

    #[test]
    fn schema_tag_exposes_parts() {
        let parsed = tag("clock.tick@12");
        assert_eq!(parsed.name(), "clock.tick");
        assert_eq!(parsed.major(), 12);
        assert_eq!(parsed.to_string(), "clock.tick@12");
    }

    #[test]
    fn schema_tag_requires_exactly_one_at() {
        assert!(SchemaTag::new("cover").is_err());
        assert!(SchemaTag::new("cover@1@2").is_err());
        assert!(SchemaTag::new("@1").is_err());
        assert!(SchemaTag::new("cover@").is_err());
    }

    #[test]
    fn schema_tag_rejects_bad_major() {
        assert!(SchemaTag::new("cover@0").is_err());
        assert!(SchemaTag::new("cover@01").is_err());
        assert!(SchemaTag::new("cover@00").is_err());
        assert!(SchemaTag::new("cover@-1").is_err());
        assert!(SchemaTag::new("cover@+1").is_err());
        assert!(SchemaTag::new("cover@1.0").is_err());
        assert!(SchemaTag::new("cover@one").is_err());
        assert!(SchemaTag::new("cover@999999999999999999999999").is_err());
    }

    #[test]
    fn schema_tag_rejects_bad_names() {
        for raw in [
            "Cover@1",
            "COVER@1",
            "1cover@1",
            ".cover@1",
            "-cover@1",
            "_cover@1",
            "cov er@1",
            "cov/er@1",
            "café@1",
            "cov\u{0}@1",
        ] {
            assert!(SchemaTag::new(raw).is_err(), "{raw:?} should be rejected");
        }
    }

    #[test]
    fn schema_tag_display_and_conversions() {
        let parsed = tag("cover@1");

        let as_string: String = parsed.clone().into();
        assert_eq!(as_string, "cover@1");

        assert_eq!(SchemaTag::try_from("cover@1").unwrap(), parsed);
        assert!(SchemaTag::try_from(String::from("cover")).is_err());
    }

    #[test]
    fn schema_tag_serde_validates_on_the_way_in() {
        let parsed = tag("cover@1");
        let json = serde_json::to_string(&parsed).unwrap();
        assert_eq!(json, r#""cover@1""#);
        assert_eq!(serde_json::from_str::<SchemaTag>(&json).unwrap(), parsed);

        assert!(serde_json::from_str::<SchemaTag>(r#""cover""#).is_err());
        assert!(serde_json::from_str::<SchemaTag>(r#""cover@0""#).is_err());
    }

    #[test]
    fn thing_delta_round_trips_through_json() {
        let upsert = ThingDelta::Upsert {
            key: key("doors/bay-1"),
            schemas: vec![tag("cover@1")],
            state: serde_json::json!({ "open": false }),
        };
        let remove = ThingDelta::Remove {
            key: key("doors/bay-1"),
        };
        let emit = ThingDelta::Emit {
            key: key("doors/bay-1"),
            schema: tag("cover@1"),
            payload: serde_json::json!({ "moved": true }),
        };

        for delta in [upsert, remove, emit] {
            let encoded = serde_json::to_string(&delta).unwrap();
            let decoded: ThingDelta = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, delta);
        }
    }

    #[test]
    fn thing_delta_exposes_its_key() {
        let delta = ThingDelta::Emit {
            key: key("doors/bay-1"),
            schema: tag("cover@1"),
            payload: serde_json::Value::Null,
        };
        assert_eq!(delta.key().as_str(), "doors/bay-1");
    }
}
