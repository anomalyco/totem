//! Shared JSON field extraction & Event normalization engine.
//!
//! Used identically by BOTH the inbound HTTP Webhook receiver and the clock-driven
//! HTTP Poller so Flows cannot distinguish push from pull (Principle 5).

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use totem_adapter_sdk::totem_core::{Event, Origin, Path, PrincipalId, SchemaName, ThingId};

/// Errors produced when normalizing a JSON payload against a [`PayloadMapping`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ExtractError {
    #[error("required JSON field '{field}' (selector '{selector}') not found in payload")]
    MissingField { field: String, selector: String },
    #[error("invalid JSON selector '{0}'")]
    InvalidSelector(String),
}

/// Declarative mapping from an arbitrary HTTP JSON body into a normalized Totem Event payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadMapping {
    /// Target versioned Totem schema (e.g. `weather.reading@1`).
    pub schema: SchemaName,
    /// Map of `output_field_name -> json_selector` (e.g. `"temperature" -> "current.temp_c"`).
    /// When empty, the entire incoming JSON value is emitted directly.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    /// Optional fields that are omitted instead of failing if absent in the source JSON.
    #[serde(default)]
    pub optional_fields: HashSet<String>,
    /// Static key-value pairs merged into the normalized JSON object (e.g. `"unit": "C"`).
    #[serde(default)]
    pub static_fields: BTreeMap<String, Value>,
    /// Optional JSON selector whose value becomes `Event.idempotency_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_field: Option<String>,
}

impl PayloadMapping {
    pub fn new(schema: SchemaName) -> Self {
        Self {
            schema,
            fields: BTreeMap::new(),
            optional_fields: HashSet::new(),
            static_fields: BTreeMap::new(),
            idempotency_field: None,
        }
    }

    pub fn with_field(
        mut self,
        output_name: impl Into<String>,
        selector: impl Into<String>,
    ) -> Self {
        self.fields.insert(output_name.into(), selector.into());
        self
    }

    pub fn with_optional_field(
        mut self,
        output_name: impl Into<String>,
        selector: impl Into<String>,
    ) -> Self {
        let name = output_name.into();
        self.fields.insert(name.clone(), selector.into());
        self.optional_fields.insert(name);
        self
    }

    pub fn with_static_field(mut self, key: impl Into<String>, value: Value) -> Self {
        self.static_fields.insert(key.into(), value);
        self
    }

    pub fn with_idempotency_field(mut self, selector: impl Into<String>) -> Self {
        self.idempotency_field = Some(selector.into());
        self
    }

    /// Extracts fields from `raw` and builds a transport-agnostic [`NormalizedObservation`].
    pub fn normalize(&self, raw: &Value) -> Result<NormalizedObservation, ExtractError> {
        let payload = if self.fields.is_empty() && self.static_fields.is_empty() {
            raw.clone()
        } else {
            let mut out = Map::new();
            for (k, v) in &self.static_fields {
                out.insert(k.clone(), v.clone());
            }
            for (output_name, selector) in &self.fields {
                match select_json_value(raw, selector)? {
                    Some(found) => {
                        out.insert(output_name.clone(), found.clone());
                    }
                    None if self.optional_fields.contains(output_name) => {}
                    None => {
                        return Err(ExtractError::MissingField {
                            field: output_name.clone(),
                            selector: selector.clone(),
                        });
                    }
                }
            }
            Value::Object(out)
        };

        let idempotency_key = match &self.idempotency_field {
            Some(sel) => select_json_value(raw, sel)?.map(value_to_key_string),
            None => None,
        };

        Ok(NormalizedObservation {
            schema: self.schema.clone(),
            payload,
            idempotency_key,
        })
    }
}

/// Transport-agnostic normalized observation ready to be emitted onto the Totem EventBus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedObservation {
    pub schema: SchemaName,
    pub payload: Value,
    pub idempotency_key: Option<String>,
}

impl NormalizedObservation {
    /// Converts this observation into a standard Totem `Event::fact` tagged with
    /// `Origin::ExternalUntrusted` provenance (Invariant 9).
    ///
    /// Both webhook push and clock-driven poll construct Events exclusively through this
    /// method so downstream Flows can never tell which transport produced them (Principle 5),
    /// while `totem-core`'s tainted-LLM guard always protects downstream physical actions.
    pub fn into_event(self, thing_id: ThingId, path: Path, emitter: PrincipalId) -> Event {
        let mut ev = Event::fact(
            thing_id,
            path,
            self.schema,
            self.payload,
            emitter,
            Origin::ExternalUntrusted,
        );
        if let Some(key) = self.idempotency_key {
            ev = ev.with_idempotency_key(key);
        }
        ev
    }
}

/// Selects a nested JSON value using either JSON Pointer (`/a/b/0`) or dot/bracket syntax (`a.b[0].c`).
pub fn select_json_value<'a>(
    root: &'a Value,
    selector: &str,
) -> Result<Option<&'a Value>, ExtractError> {
    let trimmed = selector.trim();
    if trimmed.is_empty() || trimmed == "$" || trimmed == "." {
        return Ok(Some(root));
    }
    if trimmed.starts_with('/') {
        return Ok(root.pointer(trimmed));
    }

    let mut current = root;
    let mut rest = trimmed.strip_prefix("$.").unwrap_or(trimmed);

    while !rest.is_empty() {
        if let Some(after_dot) = rest.strip_prefix('.') {
            rest = after_dot;
            continue;
        }
        if let Some(after_bracket) = rest.strip_prefix('[') {
            let Some(close) = after_bracket.find(']') else {
                return Err(ExtractError::InvalidSelector(selector.to_string()));
            };
            let idx_str = after_bracket[..close].trim();
            if (idx_str.starts_with('\'') && idx_str.ends_with('\''))
                || (idx_str.starts_with('"') && idx_str.ends_with('"'))
            {
                let key = &idx_str[1..idx_str.len() - 1];
                match current.get(key) {
                    Some(next) => current = next,
                    None => return Ok(None),
                }
            } else {
                let idx: usize = idx_str
                    .parse()
                    .map_err(|_| ExtractError::InvalidSelector(selector.to_string()))?;
                match current.get(idx) {
                    Some(next) => current = next,
                    None => return Ok(None),
                }
            }
            rest = &after_bracket[close + 1..];
            continue;
        }

        let end = rest.find(['.', '[']).unwrap_or(rest.len());
        let key = &rest[..end];
        if key.is_empty() {
            return Err(ExtractError::InvalidSelector(selector.to_string()));
        }
        match current.get(key) {
            Some(next) => current = next,
            None => return Ok(None),
        }
        rest = &rest[end..];
    }

    Ok(Some(current))
}

fn value_to_key_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_dot_bracket_and_json_pointer_fields() {
        let raw = json!({
            "event_id": "evt-42",
            "data": {
                "readings": [
                    { "temp_c": 21.5, "humidity": 48 }
                ]
            }
        });
        let mapping = PayloadMapping::new(SchemaName::parse("weather.reading@1").unwrap())
            .with_field("temperature", "data.readings[0].temp_c")
            .with_field("humidity", "/data/readings/0/humidity")
            .with_optional_field("pressure", "data.pressure")
            .with_static_field("unit", json!("C"))
            .with_idempotency_field("event_id");

        let obs = mapping.normalize(&raw).unwrap();
        assert_eq!(obs.idempotency_key.as_deref(), Some("evt-42"));
        assert_eq!(
            obs.payload,
            json!({
                "temperature": 21.5,
                "humidity": 48,
                "unit": "C"
            })
        );
    }
}
