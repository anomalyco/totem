//! Action plans and the identifiers they are allowed to name.
//!
//! A slot or a waste reminder does not perform work: it names an [`ActionConfig`], which is a
//! validated `(target_path, schema, payload)` triple. The host shell is the only code that turns
//! one into a `totem_core` Request. Keeping the shape here means a malformed target path, schema
//! tag or oversized payload fails configuration instead of failing silently at dispatch time.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::SchedulerError;

/// Longest target path an action may name.
pub const MAX_TARGET_PATH_LEN: usize = 512;

/// Longest schema tag an action may name.
pub const MAX_SCHEMA_LEN: usize = 128;

/// Largest serialized payload an action may carry (64 KiB).
pub const MAX_ACTION_PAYLOAD_BYTES: usize = 65_536;

/// Longest display name the adapter accepts.
pub const MAX_NAME_LEN: usize = 128;

/// Longest adapter name the adapter accepts.
pub const MAX_ADAPTER_NAME_LEN: usize = 64;

/// Deadline applied to an action that does not name one (5 seconds).
pub const DEFAULT_ACTION_DEADLINE_MS: u64 = 5_000;

/// Largest deadline an action may request (30 seconds).
pub const MAX_ACTION_DEADLINE_MS: u64 = 30_000;

/// One validated command a schedule or reminder dispatches on a transition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionConfig {
    /// Absolute Totem path of the Thing that should act.
    pub target_path: String,
    /// Versioned schema tag of the Request to send.
    pub schema: String,
    /// JSON payload to send as the Request body.
    #[serde(default)]
    pub payload: Value,
    /// Optional deadline in milliseconds, clamped to `1..=MAX_ACTION_DEADLINE_MS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
}

impl ActionConfig {
    /// Builds an action with the default deadline.
    pub fn new(target_path: impl Into<String>, schema: impl Into<String>, payload: Value) -> Self {
        Self {
            target_path: target_path.into(),
            schema: schema.into(),
            payload,
            deadline_ms: None,
        }
    }

    /// Overrides the request deadline in milliseconds.
    pub fn with_deadline_ms(mut self, deadline_ms: u64) -> Self {
        self.deadline_ms = Some(deadline_ms);
        self
    }

    /// Validates the path, the schema tag and the payload's serialized size.
    pub fn validate(&self) -> Result<(), SchedulerError> {
        validate_totem_path(&self.target_path)?;
        validate_schema_tag(&self.schema)?;
        let encoded = serde_json::to_vec(&self.payload).map_err(|err| {
            SchedulerError::InvalidConfig(format!("action payload is not JSON: {err}"))
        })?;
        if encoded.len() > MAX_ACTION_PAYLOAD_BYTES {
            return Err(SchedulerError::TooMany {
                field: "action payload bytes",
                count: encoded.len(),
                max: MAX_ACTION_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }

    /// Returns the bounded deadline this action should use.
    pub fn bounded_deadline_ms(&self) -> u64 {
        self.deadline_ms
            .unwrap_or(DEFAULT_ACTION_DEADLINE_MS)
            .clamp(1, MAX_ACTION_DEADLINE_MS)
    }
}

/// Validates an absolute Totem path with the same character rules `totem_core::Path` enforces.
pub fn validate_totem_path(path: &str) -> Result<(), SchedulerError> {
    if path.is_empty() || path.len() > MAX_TARGET_PATH_LEN {
        return Err(SchedulerError::InvalidPath {
            path: path.to_owned(),
            reason: format!("length must be 1..={MAX_TARGET_PATH_LEN}"),
        });
    }
    if !path.starts_with('/') {
        return Err(SchedulerError::InvalidPath {
            path: path.to_owned(),
            reason: "must start with '/'".to_owned(),
        });
    }
    if path == "/" {
        return Ok(());
    }
    if path.ends_with('/') {
        return Err(SchedulerError::InvalidPath {
            path: path.to_owned(),
            reason: "must not end with '/'".to_owned(),
        });
    }
    for segment in path.get(1..).unwrap_or_default().split('/') {
        if !is_valid_path_segment(segment) {
            return Err(SchedulerError::InvalidPath {
                path: path.to_owned(),
                reason: format!("invalid segment {segment:?}"),
            });
        }
    }
    Ok(())
}

/// Returns whether one path segment uses only Totem's supported characters.
pub fn is_valid_path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Validates a versioned schema tag (`family@major`) using `totem_core::SchemaName`'s rules.
pub fn validate_schema_tag(schema: &str) -> Result<(), SchedulerError> {
    if schema.is_empty() || schema.len() > MAX_SCHEMA_LEN {
        return Err(SchedulerError::InvalidSchema {
            schema: schema.to_owned(),
            reason: format!("length must be 1..={MAX_SCHEMA_LEN}"),
        });
    }
    let Some((family, version)) = schema.rsplit_once('@') else {
        return Err(SchedulerError::InvalidSchema {
            schema: schema.to_owned(),
            reason: "must follow 'name@major'".to_owned(),
        });
    };
    if family.is_empty()
        || !family
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase())
        || !family
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    {
        return Err(SchedulerError::InvalidSchema {
            schema: schema.to_owned(),
            reason: format!("invalid schema family {family:?}"),
        });
    }
    let major = version
        .parse::<u32>()
        .map_err(|_| SchedulerError::InvalidSchema {
            schema: schema.to_owned(),
            reason: format!("major version {version:?} is not a u32"),
        })?;
    if major == 0 {
        return Err(SchedulerError::InvalidSchema {
            schema: schema.to_owned(),
            reason: "major version must be >= 1".to_owned(),
        });
    }
    Ok(())
}

/// Validates a human-readable display name.
pub fn validate_name(field: &'static str, name: &str) -> Result<(), SchedulerError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_NAME_LEN {
        return Err(SchedulerError::InvalidName {
            field,
            reason: format!("length must be 1..={MAX_NAME_LEN}"),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(SchedulerError::InvalidName {
            field,
            reason: "must not contain control characters".to_owned(),
        });
    }
    Ok(())
}

/// Validates the adapter name, which becomes the `/adapters/<name>` principal segment.
pub fn validate_adapter_name(name: &str) -> Result<(), SchedulerError> {
    let valid = !name.is_empty()
        && name.len() <= MAX_ADAPTER_NAME_LEN
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'));
    if valid {
        Ok(())
    } else {
        Err(SchedulerError::InvalidAdapterName(name.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn totem_paths_accept_the_core_vocabulary_and_reject_the_rest() {
        assert!(validate_totem_path("/devices/kitchen/lamp").is_ok());
        assert!(validate_totem_path("/").is_ok());
        assert!(validate_totem_path("devices/lamp").is_err());
        assert!(validate_totem_path("/devices/lamp/").is_err());
        assert!(validate_totem_path("/devices/../lamp").is_err());
        assert!(validate_totem_path("/devices/kitchen lamp").is_err());
    }

    #[test]
    fn schema_tags_follow_family_at_major() {
        assert!(validate_schema_tag("switch@1").is_ok());
        assert!(validate_schema_tag("thermostat.setpoint@2").is_ok());
        assert!(validate_schema_tag("switch").is_err());
        assert!(validate_schema_tag("Switch@1").is_err());
        assert!(validate_schema_tag("switch@0").is_err());
        assert!(validate_schema_tag("switch@x").is_err());
    }

    #[test]
    fn actions_reject_oversized_payloads() {
        let action = ActionConfig::new(
            "/devices/lamp",
            "switch@1",
            Value::String("x".repeat(MAX_ACTION_PAYLOAD_BYTES + 1)),
        );
        assert!(action.validate().is_err());
    }

    #[test]
    fn adapter_names_are_single_canonical_segments() {
        assert!(validate_adapter_name("scheduler").is_ok());
        assert!(validate_adapter_name("scheduler_v2").is_ok());
        assert!(validate_adapter_name("").is_err());
        assert!(validate_adapter_name("My Scheduler").is_err());
    }

    #[test]
    fn deadlines_are_bounded() {
        let action = ActionConfig::new("/devices/lamp", "switch@1", json!({"on": true}))
            .with_deadline_ms(10_000_000);
        assert_eq!(action.bounded_deadline_ms(), MAX_ACTION_DEADLINE_MS);
    }
}
