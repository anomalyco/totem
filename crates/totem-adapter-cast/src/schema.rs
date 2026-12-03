//! The pure schema vocabulary this adapter speaks: tags and JSON Schema documents.
//!
//! Three of the four schemas are owned here. The fourth, `media_player@1`, is **not**: it is the
//! normalized media vocabulary Totem already ships in `totem-adapter-media`, and this adapter
//! reuses that crate's descriptor rather than declaring a second one. Two adapters registering
//! one schema name with different documents would make the second registration fail in the core,
//! so a local copy would be a latent mount-time error rather than a convenience.
//!
//! | Tag | Shape | Why it exists |
//! | --- | --- | --- |
//! | `media_player@1` | state + command | the normalized player vocabulary, shared with every other media adapter |
//! | `cast.announce@1` | state + command | casting one audio or TTS URL to a receiver, with its lifecycle |
//! | `cast.control@1` | command | the transport verbs `media_player@1` has no word for: seek, load, launch, stop an app |
//! | `cast.status@1` | state | this adapter's own health, as counts and booleans |
//!
//! `cast.announce@1` is deliberately **not** `media.announce@1`: an announcement here is a Cast
//! `LOAD` of an audio URL rather than a speaker's transport takeover, so the two descriptors
//! differ and one versioned name cannot carry both.
//!
//! Every function here returns a plain [`serde_json::Value`]. The bus-facing flags — `retained`,
//! `ephemeral`, [`SafetyClass`](totem_adapter_sdk::totem_core::SafetyClass) — belong to the host
//! module, which is where a descriptor becomes a registration.
//!
//! # Example
//!
//! ```
//! use totem_adapter_cast::schema;
//!
//! assert_eq!(schema::ANNOUNCE_SCHEMA_TAG, "cast.announce@1");
//! let announce = schema::announce_json_schema();
//! assert_eq!(announce["oneOf"].as_array().map(Vec::len), Some(2));
//! ```

use serde_json::{json, Value};

/// Canonical tag of the normalized player vocabulary, owned by `totem-adapter-media`.
pub const MEDIA_PLAYER_SCHEMA_TAG: &str = "media_player@1";
/// Tag of the announcement vocabulary: facts about an announcement and requests to start one.
pub const ANNOUNCE_SCHEMA_TAG: &str = "cast.announce@1";
/// Tag of the Cast transport extensions `media_player@1` has no word for.
pub const CONTROL_SCHEMA_TAG: &str = "cast.control@1";
/// Tag of this adapter's own status thing.
pub const STATUS_SCHEMA_TAG: &str = "cast.status@1";

/// Longest free-text field any schema in this crate allows, in characters.
pub const MAX_TEXT_CHARS: usize = 256;
/// Longest URI any schema in this crate allows, in characters.
pub const MAX_URI_CHARS: usize = 2048;
/// Longest announcement duration any schema allows, in milliseconds.
pub const MAX_ANNOUNCE_MS: u64 = 120_000;

/// The `media_player@1` JSON Schema, taken from the crate that owns it.
///
/// Delegating is what keeps the two adapters' registrations identical; a local copy could drift
/// and would then fail to register.
#[must_use]
pub fn media_player_json_schema() -> Value {
    totem_adapter_media::schema::media_player_json_schema()
}

/// The `cast.announce@1` JSON Schema: one versioned name for announcement facts and requests.
///
/// Both shapes are documented as a `oneOf`, the way `media_player@1` documents a state and a
/// command, so a valid request never violates the adapter's own declaration. Volume is the
/// normalized `0.0..=1.0` fraction a Cast receiver speaks, not a percentage.
#[must_use]
pub fn announce_json_schema() -> Value {
    json!({
        "type": "object",
        "title": ANNOUNCE_SCHEMA_TAG,
        "description": "Announcement lifecycle facts and requests to cast one audio URL to one receiver",
        "oneOf": [
            {
                "title": "state",
                "description": "A cast.announce@1 fact: where one announcement is in its lifecycle",
                "type": "object",
                "required": ["phase", "kind"],
                "additionalProperties": false,
                "properties": {
                    "phase": {
                        "type": "string",
                        "enum": ["started", "finished", "failed"]
                    },
                    "kind": { "type": "string", "enum": ["tts", "doorbell", "intercom"] },
                    "volume": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "duration_ms": { "type": "integer", "minimum": 0, "maximum": MAX_ANNOUNCE_MS },
                    "restored": { "type": "boolean" }
                }
            },
            {
                "title": "command",
                "description": "A cast.announce@1 request: cast one announcement to one receiver",
                "type": "object",
                "required": ["action", "uri"],
                "additionalProperties": false,
                "properties": {
                    "action": { "type": "string", "enum": ["announce"] },
                    "uri": {
                        "description": "http/https URI of the audio to cast",
                        "type": "string",
                        "maxLength": MAX_URI_CHARS
                    },
                    "content_type": {
                        "description": "Media content type of the URI; audio/mpeg when absent",
                        "type": "string",
                        "maxLength": 64
                    },
                    "kind": { "type": "string", "enum": ["tts", "doorbell", "intercom"] },
                    "volume": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "duration_ms": { "type": "integer", "minimum": 0, "maximum": MAX_ANNOUNCE_MS },
                    "restore": { "type": "boolean" }
                }
            }
        ]
    })
}

/// The `cast.control@1` JSON Schema: the transport verbs this adapter adds.
///
/// Every accepted action word is enumerated, and each parameter names the one action that takes
/// it, so a payload that mixes them is rejected by
/// [`ControlCommand`](super::codec::ControlCommand) rather than merely being undocumented here.
#[must_use]
pub fn control_json_schema() -> Value {
    json!({
        "type": "object",
        "title": CONTROL_SCHEMA_TAG,
        "description": "Cast transport extensions: seek, load a URI, launch an app and stop an app",
        "required": ["action"],
        "additionalProperties": false,
        "properties": {
            "action": {
                "type": "string",
                "enum": ["seek", "load", "launch_app", "stop_app"]
            },
            "position_secs": {
                "description": "Only seek accepts this parameter, in seconds",
                "type": "number",
                "minimum": 0.0
            },
            "uri": {
                "description": "Only load accepts this parameter",
                "type": "string",
                "maxLength": MAX_URI_CHARS
            },
            "content_type": {
                "description": "Only load accepts this parameter",
                "type": "string",
                "maxLength": 64
            },
            "app_id": {
                "description": "Only launch_app accepts this parameter",
                "type": "string",
                "maxLength": 32
            },
            "session_id": {
                "description": "Only stop_app accepts this parameter",
                "type": "string",
                "maxLength": 128
            }
        }
    })
}

/// The `cast.status@1` JSON Schema: this adapter's own health.
///
/// Every field is a count or a boolean the codec computed for itself, so no receiver can write
/// into it, and every field is required so a consumer always sees the whole picture.
#[must_use]
pub fn status_json_schema() -> Value {
    json!({
        "type": "object",
        "title": STATUS_SCHEMA_TAG,
        "description": "The Cast adapter's own view of its receivers, connections and announcements",
        "required": [
            "devices",
            "connected_devices",
            "sessions",
            "announcements_in_flight",
            "announcements_started",
            "announcements_finished",
            "frames_decoded",
            "frames_rejected",
            "invalid_requests",
            "consecutive_failures",
            "last_connect_ok",
            "degraded"
        ],
        "additionalProperties": false,
        "properties": {
            "devices": { "type": "integer", "minimum": 0 },
            "connected_devices": { "type": "integer", "minimum": 0 },
            "sessions": { "type": "integer", "minimum": 0 },
            "announcements_in_flight": { "type": "integer", "minimum": 0 },
            "announcements_started": { "type": "integer", "minimum": 0 },
            "announcements_finished": { "type": "integer", "minimum": 0 },
            "frames_decoded": { "type": "integer", "minimum": 0 },
            "frames_rejected": { "type": "integer", "minimum": 0 },
            "invalid_requests": { "type": "integer", "minimum": 0 },
            "consecutive_failures": { "type": "integer", "minimum": 0 },
            "last_connect_ok": { "type": ["boolean", "null"] },
            "degraded": { "type": "boolean" }
        }
    })
}

/// Every JSON Schema this adapter owns or re-exports, in a stable order.
#[must_use]
pub fn all_json_schemas() -> Vec<(&'static str, Value)> {
    vec![
        (MEDIA_PLAYER_SCHEMA_TAG, media_player_json_schema()),
        (ANNOUNCE_SCHEMA_TAG, announce_json_schema()),
        (CONTROL_SCHEMA_TAG, control_json_schema()),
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
    fn the_announce_schema_documents_both_shapes() {
        let schema = announce_json_schema();
        let branches = schema["oneOf"].as_array().expect("two branches");
        assert_eq!(branches.len(), 2);

        let state = &branches[0];
        assert_eq!(state["required"], json!(["phase", "kind"]));
        assert_eq!(
            state["properties"]["phase"]["enum"],
            json!(["started", "finished", "failed"])
        );
        assert_eq!(state["additionalProperties"], false);

        let command = &branches[1];
        assert_eq!(command["required"], json!(["action", "uri"]));
        assert_eq!(command["properties"]["action"]["enum"], json!(["announce"]));
        assert_eq!(
            command["properties"]["kind"]["enum"],
            json!(["tts", "doorbell", "intercom"])
        );
        assert_eq!(command["properties"]["volume"]["maximum"], 1.0);
        assert_eq!(command["properties"]["volume"]["minimum"], 0.0);
        assert_eq!(command["additionalProperties"], false);
    }

    #[test]
    fn the_announce_schema_is_not_the_sonos_one() {
        assert_ne!(
            ANNOUNCE_SCHEMA_TAG, "media.announce@1",
            "two adapters registering one name with different documents would fail to register"
        );
    }

    #[test]
    fn the_control_schema_enumerates_every_action() {
        let schema = control_json_schema();
        assert_eq!(
            schema["properties"]["action"]["enum"],
            json!(["seek", "load", "launch_app", "stop_app"])
        );
        assert_eq!(schema["required"], json!(["action"]));
        assert_eq!(schema["additionalProperties"], false);
        for parameter in [
            "position_secs",
            "uri",
            "content_type",
            "app_id",
            "session_id",
        ] {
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
        let status = status_json_schema();
        let required = status["required"].as_array().expect("required list");
        assert_eq!(required.len(), 12);
        for field in required {
            let field = field.as_str().expect("field name");
            assert!(
                status["properties"].get(field).is_some(),
                "the status schema must document {field}"
            );
        }
        assert_eq!(
            status["properties"]["last_connect_ok"]["type"],
            json!(["boolean", "null"])
        );
        assert_eq!(status["additionalProperties"], false);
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
        assert_eq!(all_json_schemas().len(), 4);
    }
}
