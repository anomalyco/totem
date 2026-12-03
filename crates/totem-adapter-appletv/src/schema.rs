//! The pure Totem vocabulary this adapter speaks: schema tags and JSON Schema documents.
//!
//! | Tag | Shape | Why it exists |
//! | --- | --- | --- |
//! | `media_player@1` | state + command | the normalized player vocabulary, owned by `totem-adapter-media` |
//! | `appletv.remote@1` | command | remote key presses, app launch and power, which the normalized vocabulary has no word for |
//! | `appletv.status@1` | state | this adapter's own health, as counts and booleans only |
//!
//! `media_player@1` is **not** redeclared here: [`media_player_json_schema`] returns the
//! descriptor `totem-adapter-media` owns, because the core refuses a second registration of one
//! schema name that disagrees with the first. The bus-facing flags — `retained`, `ephemeral`,
//! `SafetyClass` — belong to the host module, which is where a descriptor becomes a registration.
//!
//! The `appletv.remote@1` key enumeration is *derived* from [`RemoteKey`], so the schema and the
//! codec can never disagree about which words exist.
//!
//! # Example
//!
//! ```
//! use totem_adapter_appletv::schema;
//!
//! assert_eq!(schema::REMOTE_SCHEMA_TAG, "appletv.remote@1");
//! let remote = schema::remote_json_schema();
//! assert_eq!(remote["required"], serde_json::json!(["action"]));
//! ```

use serde_json::{json, Value};

use crate::companion::RemoteKey;
use crate::endpoint::MAX_BUNDLE_ID_CHARS;

/// Canonical tag of the normalized player vocabulary, owned by `totem-adapter-media`.
pub const MEDIA_PLAYER_SCHEMA_TAG: &str = "media_player@1";
/// Tag of the remote-control vocabulary.
pub const REMOTE_SCHEMA_TAG: &str = "appletv.remote@1";
/// Tag of this adapter's own status thing.
pub const STATUS_SCHEMA_TAG: &str = "appletv.status@1";

/// Longest free-text field any schema in this crate allows, in characters.
pub const MAX_TEXT_CHARS: usize = 256;

/// The `media_player@1` JSON Schema, taken from the crate that owns it.
///
/// Delegating is what keeps the two adapters' registrations identical; a local copy could drift
/// and would then fail to register.
#[must_use]
pub fn media_player_json_schema() -> Value {
    totem_adapter_media::schema::media_player_json_schema()
}

/// The `appletv.remote@1` JSON Schema: the control verbs `media_player@1` has no word for.
///
/// Every accepted action is enumerated, every accepted key is enumerated from [`RemoteKey`], and
/// each parameter names the one action that takes it, so a payload that mixes them is rejected by
/// [`RemoteCommand`](crate::codec::RemoteCommand) rather than merely being undocumented here.
#[must_use]
pub fn remote_json_schema() -> Value {
    json!({
        "type": "object",
        "title": REMOTE_SCHEMA_TAG,
        "description": "Remote key presses, application launch and power for one Apple TV",
        "required": ["action"],
        "additionalProperties": false,
        "properties": {
            "action": {
                "type": "string",
                "enum": ["press", "launch_app", "wake", "sleep"]
            },
            "key": {
                "description": "Only press accepts this parameter",
                "type": "string",
                "enum": RemoteKey::ALL.map(RemoteKey::as_str)
            },
            "bundle_id": {
                "description": "Only launch_app accepts this parameter",
                "type": "string",
                "maxLength": MAX_BUNDLE_ID_CHARS
            }
        }
    })
}

/// The `appletv.status@1` JSON Schema: this adapter's own health.
///
/// Every field is a count or a boolean the codec computed for itself, so no device can write into
/// it, and every field is required so a consumer always sees the whole picture.
#[must_use]
pub fn status_json_schema() -> Value {
    json!({
        "type": "object",
        "title": STATUS_SCHEMA_TAG,
        "description": "The Apple TV adapter's own view of its devices and its polling",
        "required": [
            "devices",
            "paired_devices",
            "reachable_devices",
            "consecutive_failures",
            "last_poll_ok",
            "degraded"
        ],
        "additionalProperties": false,
        "properties": {
            "devices": { "type": "integer", "minimum": 0 },
            "paired_devices": { "type": "integer", "minimum": 0 },
            "reachable_devices": { "type": "integer", "minimum": 0 },
            "consecutive_failures": { "type": "integer", "minimum": 0 },
            "last_poll_ok": { "type": ["boolean", "null"] },
            "degraded": { "type": "boolean" }
        }
    })
}

/// Every JSON Schema this adapter owns or re-exports, in a stable order.
#[must_use]
pub fn all_json_schemas() -> Vec<(&'static str, Value)> {
    vec![
        (MEDIA_PLAYER_SCHEMA_TAG, media_player_json_schema()),
        (REMOTE_SCHEMA_TAG, remote_json_schema()),
        (STATUS_SCHEMA_TAG, status_json_schema()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_player_schema_is_the_shared_one() {
        assert_eq!(
            media_player_json_schema(),
            totem_adapter_media::schema::media_player_json_schema(),
            "the shared descriptor must be reused, not copied"
        );
        assert_eq!(MEDIA_PLAYER_SCHEMA_TAG, "media_player@1");
    }

    #[test]
    fn the_remote_schema_enumerates_every_action_and_every_key() {
        let schema = remote_json_schema();
        assert_eq!(schema["required"], json!(["action"]));
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["properties"]["action"]["enum"],
            json!(["press", "launch_app", "wake", "sleep"])
        );
        assert_eq!(
            schema["properties"]["key"]["enum"],
            json!(RemoteKey::ALL.map(RemoteKey::as_str)),
            "the key enumeration is derived from the codec, so the two cannot drift"
        );
        assert_eq!(
            schema["properties"]["bundle_id"]["maxLength"],
            json!(MAX_BUNDLE_ID_CHARS)
        );
        for parameter in ["key", "bundle_id"] {
            assert!(
                schema["properties"][parameter]["description"]
                    .as_str()
                    .is_some_and(|text| text.contains("Only")),
                "{parameter} must say which action takes it"
            );
        }
    }

    #[test]
    fn the_status_schema_requires_every_field() {
        let schema = status_json_schema();
        let required = schema["required"].as_array().expect("required list");
        assert_eq!(required.len(), 6);
        for field in required {
            let field = field.as_str().expect("field name");
            assert!(
                schema["properties"].get(field).is_some(),
                "the status schema must document {field}"
            );
        }
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["properties"]["last_poll_ok"]["type"],
            json!(["boolean", "null"])
        );
    }

    #[test]
    fn every_schema_is_an_object_with_a_title_and_survives_serialization() {
        for (tag, schema) in all_json_schemas() {
            assert_eq!(schema["type"], "object", "{tag}");
            let rendered = schema.to_string();
            assert!(
                rendered.contains(tag) || tag == MEDIA_PLAYER_SCHEMA_TAG,
                "{tag}"
            );
            let round_tripped: Value =
                serde_json::from_str(&rendered).expect("schema is valid json");
            assert_eq!(round_tripped, schema, "{tag}");
        }
        assert_eq!(all_json_schemas().len(), 3);
    }
}
