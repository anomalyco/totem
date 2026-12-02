//! Versioned Schema descriptors and the in-memory SchemaRegistry.
//!
//! Enforces:
//! - Major version in the schema name (`name@major`)
//! - Invariant 5: `retained` flag for in-memory last-value replay
//! - Invariant 11: `ephemeral` flag blocking Storage and Agent subscribers
//! - `SafetyClass`: distinguishing `Standard` vs `Critical` schemas for
//!   newly mounted Thing protection under path-glob grants.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;

use crate::error::CoreError;

/// Validated versioned schema identifier in the form `name@major` (e.g. `reading@1`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(try_from = "String", into = "String")]
pub struct SchemaName(String);

impl SchemaName {
    /// Parses and validates a `name@major` schema identifier.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let s = raw.as_ref();
        let Some((family, version_str)) = s.rsplit_once('@') else {
            return Err(CoreError::InvalidSchemaName {
                name: s.to_string(),
                reason: "must follow 'name@major' format".to_string(),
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
            return Err(CoreError::InvalidSchemaName {
                name: s.to_string(),
                reason: format!("invalid schema family '{family}'"),
            });
        }
        let major: u32 = version_str.parse().map_err(|_| CoreError::InvalidSchemaName {
            name: s.to_string(),
            reason: format!("major version '{version_str}' is not a valid u32"),
        })?;
        if major == 0 {
            return Err(CoreError::InvalidSchemaName {
                name: s.to_string(),
                reason: "major version must be >= 1".to_string(),
            });
        }
        Ok(Self(format!("{family}@{major}")))
    }

    /// Returns the full `name@major` string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the schema family before `@`.
    pub fn family(&self) -> &str {
        self.0.rsplit_once('@').map(|(f, _)| f).unwrap_or(&self.0)
    }

    /// Returns the major version after `@`.
    pub fn major(&self) -> u32 {
        self.0
            .rsplit_once('@')
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(1)
    }

    /// Reserved system schema for suspended `Ask` grant requests.
    pub fn grant_ask() -> Self {
        Self("grant.ask@1".to_string())
    }

    /// Reserved system schema for signed human approval decisions.
    pub fn grant_approved() -> Self {
        Self("grant.approved@1".to_string())
    }

    /// Reserved system schema for human denial decisions.
    pub fn grant_denied() -> Self {
        Self("grant.denied@1".to_string())
    }

    /// Reserved system schema for grant revocation notices.
    pub fn grant_revoked() -> Self {
        Self("grant.revoked@1".to_string())
    }

    /// Reserved system schema for synthetic bus request rejections.
    pub fn request_rejected() -> Self {
        Self("request.rejected@1".to_string())
    }

    /// Reserved system schema for adapter lifecycle health reporting.
    pub fn adapter_health() -> Self {
        Self("adapter.health@1".to_string())
    }

    /// Reserved system schema evaluated during `BusAction::Mount` checks.
    pub fn path_mount() -> Self {
        Self("path.mount@1".to_string())
    }

    /// Returns `true` if this schema is reserved strictly for internal bus emission
    /// (`grant.*` and `request.rejected@1`).
    pub fn is_reserved_bus_schema(&self) -> bool {
        let family = self.family();
        family == "grant"
            || family.starts_with("grant.")
            || self.as_str() == "request.rejected@1"
    }
}

impl TryFrom<String> for SchemaName {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<SchemaName> for String {
    fn from(value: SchemaName) -> Self {
        value.0
    }
}

impl fmt::Display for SchemaName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Pattern matching schemas in routes and grants.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum SchemaPattern {
    /// Matches any schema (`*`).
    Any,
    /// Matches any major version of a schema family (e.g. `reading`).
    Family(String),
    /// Matches one exact versioned schema (e.g. `reading@1`).
    Exact(SchemaName),
}

impl SchemaPattern {
    /// Parses `*`, `family@major`, or `family` into a `SchemaPattern`.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let s = raw.as_ref().trim();
        if s == "*" {
            return Ok(Self::Any);
        }
        if s.contains('@') {
            return Ok(Self::Exact(SchemaName::parse(s)?));
        }
        if s.is_empty()
            || !s.chars().next().is_some_and(|c| c.is_ascii_lowercase())
            || !s
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        {
            return Err(CoreError::InvalidSchemaName {
                name: s.to_string(),
                reason: "invalid schema pattern".to_string(),
            });
        }
        Ok(Self::Family(s.to_string()))
    }

    /// Returns `true` if `schema` matches this pattern.
    pub fn matches(&self, schema: &SchemaName) -> bool {
        match self {
            Self::Any => true,
            Self::Family(family) => schema.family() == family,
            Self::Exact(exact) => exact == schema,
        }
    }

    /// Specificity tier used as tie-breaker in deterministic grant evaluation.
    pub fn specificity(&self) -> u8 {
        match self {
            Self::Any => 0,
            Self::Family(_) => 1,
            Self::Exact(_) => 2,
        }
    }

    /// Returns `true` if every schema matched by `self` is also matched by `parent`.
    pub fn is_subset_of(&self, parent: &SchemaPattern) -> bool {
        match (self, parent) {
            (_, Self::Any) => true,
            (Self::Any, _) => false,
            (Self::Family(c), Self::Family(p)) => c == p,
            (Self::Family(_), Self::Exact(_)) => false,
            (Self::Exact(c), Self::Family(p)) => c.family() == p,
            (Self::Exact(c), Self::Exact(p)) => c == p,
        }
    }
}

/// Classification of a subscriber used for Invariant 11 (`ephemeral` schema enforcement).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SubscriberClass {
    /// Regular adapter or human session.
    #[default]
    Standard,
    /// Persistence / recorder / archive adapter. Never receives `ephemeral` events.
    Storage,
    /// Autonomous LLM / agent adapter. Never receives `ephemeral` events.
    Agent,
}

/// Generic safety classification of a schema.
///
/// Newly mounted Things matched by a path-glob grant on a `Critical` schema
/// are never silently auto-allowed; they downgrade to `Ask` until approved/pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SafetyClass {
    /// Normal telemetry or non-critical actuation.
    #[default]
    Standard,
    /// Safety-sensitive actuation or privileged control surface.
    Critical,
}

/// Versioned payload schema descriptor registered in `SchemaRegistry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Schema {
    pub name: SchemaName,
    /// Invariant 5: if true (and not ephemeral), the bus keeps the latest event
    /// per `(ThingId, SchemaName)` in memory only and delivers it to new subscribers.
    pub retained: bool,
    /// Invariant 11: if true, Storage and Agent subscribers can never receive events
    /// of this schema, and the bus never caches it in the retained map.
    pub ephemeral: bool,
    /// Safety classification governing newly mounted Things under path-glob grants.
    #[serde(default)]
    pub safety: SafetyClass,
    /// JSON Schema describing the payload shape.
    pub json_schema: serde_json::Value,
    /// Human-readable description of the schema.
    #[serde(default)]
    pub description: String,
}

impl Schema {
    /// Creates a standard non-retained, non-ephemeral schema descriptor.
    pub fn new(name: SchemaName, json_schema: serde_json::Value) -> Self {
        Self {
            name,
            retained: false,
            ephemeral: false,
            safety: SafetyClass::Standard,
            json_schema,
            description: String::new(),
        }
    }

    pub fn with_retained(mut self, retained: bool) -> Self {
        self.retained = retained;
        self
    }

    pub fn with_ephemeral(mut self, ephemeral: bool) -> Self {
        self.ephemeral = ephemeral;
        self
    }

    pub fn with_safety(mut self, safety: SafetyClass) -> Self {
        self.safety = safety;
        self
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }
}

/// In-memory registry of versioned schemas.
///
/// Descriptors are stored behind `Arc` so hot-path callers can share a descriptor with a
/// cheap reference-count bump instead of deep-cloning the JSON Schema and description on
/// every emit and every route delivery check.
#[derive(Debug)]
pub struct SchemaRegistry {
    schemas: RwLock<BTreeMap<SchemaName, Arc<Schema>>>,
}

impl Default for SchemaRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SchemaRegistry {
    /// Creates a `SchemaRegistry` pre-populated with core system schemas.
    pub fn new() -> Self {
        let mut map = BTreeMap::new();
        let builtins = [
            Schema::new(
                SchemaName::grant_ask(),
                json!({ "type": "object", "required": ["approval_id", "correlation_id", "payload_hash", "expires_at"] }),
            )
            .with_description("Emitted when a request suspends waiting for explicit human approval"),
            Schema::new(
                SchemaName::grant_approved(),
                json!({ "type": "object", "required": ["approval_id", "correlation_id", "payload_hash", "expires_at", "approved"] }),
            )
            .with_description("Emitted by an authorized approver to release a suspended Ask request"),
            Schema::new(
                SchemaName::grant_denied(),
                json!({ "type": "object", "required": ["approval_id", "correlation_id", "payload_hash", "expires_at", "approved"] }),
            )
            .with_description("Emitted by an authorized approver to reject a suspended Ask request"),
            Schema::new(
                SchemaName::grant_revoked(),
                json!({ "type": "object", "required": ["principal", "grant_epoch"] }),
            )
            .with_description("Emitted when a principal's grant epoch advances due to revocation"),
            Schema::new(
                SchemaName::request_rejected(),
                json!({ "type": "object", "required": ["correlation_id", "reason"] }),
            )
            .with_description("Synthetically emitted by the bus when a request cannot be satisfied"),
            Schema::new(
                SchemaName::adapter_health(),
                json!({ "type": "object", "required": ["adapter", "status"] }),
            )
            .with_retained(true)
            .with_description("Retained adapter lifecycle status"),
            Schema::new(
                SchemaName::path_mount(),
                json!({ "type": "object" }),
            )
            .with_description("Reserved schema used when evaluating BusAction::Mount grants"),
        ];
        for schema in builtins {
            map.insert(schema.name.clone(), Arc::new(schema));
        }
        Self {
            schemas: RwLock::new(map),
        }
    }

    /// Registers a schema. Re-registering an identical descriptor is idempotent;
    /// re-registering with conflicting metadata or JSON schema fails.
    pub fn register(&self, schema: Schema) -> Result<(), CoreError> {
        let mut guard = self.schemas.write();
        if let Some(existing) = guard.get(&schema.name) {
            if **existing == schema {
                return Ok(());
            }
            return Err(CoreError::SchemaConflict(schema.name.to_string()));
        }
        guard.insert(schema.name.clone(), Arc::new(schema));
        Ok(())
    }

    /// Looks up a schema by exact `SchemaName`.
    pub fn get(&self, name: &SchemaName) -> Option<Schema> {
        self.schemas.read().get(name).map(|s| (**s).clone())
    }

    /// Looks up a schema by exact `SchemaName` and shares it without deep-cloning the
    /// descriptor (cheap `Arc` clone).
    ///
    /// Used on the per-event hot path where the caller only needs to read the descriptor's
    /// flags and JSON Schema, never to own a mutable copy.
    pub(crate) fn get_arc(&self, name: &SchemaName) -> Option<Arc<Schema>> {
        self.schemas.read().get(name).cloned()
    }

    /// Lists all registered schemas in deterministic sorted order.
    pub fn list(&self) -> Vec<Schema> {
        self.schemas
            .read()
            .values()
            .map(|s| (**s).clone())
            .collect()
    }

    /// Returns `true` if the schema is registered as `retained` and NOT `ephemeral`.
    pub fn is_retained(&self, name: &SchemaName) -> bool {
        self.schemas
            .read()
            .get(name)
            .is_some_and(|s| s.retained && !s.ephemeral)
    }

    /// Returns `true` if the schema is registered as `ephemeral`.
    pub fn is_ephemeral(&self, name: &SchemaName) -> bool {
        self.schemas.read().get(name).is_some_and(|s| s.ephemeral)
    }

    /// Returns the `SafetyClass` of a schema (defaults to `Standard` if unregistered).
    pub fn safety_class(&self, name: &SchemaName) -> SafetyClass {
        self.schemas
            .read()
            .get(name)
            .map(|s| s.safety)
            .unwrap_or(SafetyClass::Standard)
    }
}
