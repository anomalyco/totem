//! The pure schema vocabulary this adapter speaks: tags and JSON Schema documents.
//!
//! Three of the four schemas are owned here. The fourth, `media_player@1`, is **not**: it is the
//! normalized media vocabulary Wrath already ships in `wrath-adapter-media`, and this adapter
//! reuses that crate's descriptor rather than declaring a second one. Two adapters registering
//! one schema name with different documents would make the second registration fail in the core,
//! so a local copy would be a latent mount-time error rather than a convenience.
//!
//! | Tag | Shape | Why it exists |
//! | --- | --- | --- |
//! | `media_player@1` | state + command | the normalized player vocabulary, shared with every other media adapter |
//! | `tv@1` | state | power, active input and remote-key state, in the shape the HomeKit Bridge projects to `Television` (`D8`) and `Input Source` (`D9`) |
//! | `tv.request@1` | command | the writes the Bridge sends back: `active`, `active_identifier`, `remote_key`, plus the verbs `tv@1` has no word for |
//! | `tv.status@1` | state | this adapter's own health, as counts and booleans only |
//!
//! # `tv@1` is not this crate's invention
//!
//! [`tv_json_schema`] reproduces, field for field, the descriptor
//! `wrath-adapter-homekit-controller` already registers for `tv@1`. The core refuses a second
//! registration of one schema name that disagrees with the first, so the two must stay identical;
//! `tests/boundary_rules.rs` pins every property so a drift is a failing test rather than a
//! mount-time error.
//!
//! Because that descriptor sets no `additionalProperties`, a `tv@1` fact may carry the flat
//! `Input Source` fields the Bridge reads (`identifier`, `input_name`, `input_source_type`,
//! `input_device_type`, `is_configured`) and the `inputs` list a flow or a UI wants, without
//! violating the schema it was registered under.
//!
//! Every function here returns a plain [`serde_json::Value`]. The bus-facing flags — `retained`,
//! `ephemeral`, [`SafetyClass`](wrath_adapter_sdk::wrath_core::SafetyClass) — belong to the host
//! module, which is where a descriptor becomes a registration.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_tv::schema;
//!
//! assert_eq!(schema::TV_SCHEMA_TAG, "tv@1");
//! assert!(schema::tv_json_schema()["properties"].get("active_identifier").is_some());
//! assert_eq!(
//!     schema::media_player_json_schema(),
//!     wrath_adapter_media::schema::media_player_json_schema(),
//!     "the shared descriptor is reused, not copied"
//! );
//! ```

use serde_json::{json, Value};

/// Canonical tag of the normalized player vocabulary, owned by `wrath-adapter-media`.
pub const MEDIA_PLAYER_SCHEMA_TAG: &str = "media_player@1";
/// Tag of the television state vocabulary the HomeKit Bridge projects to `Television` (`D8`).
pub const TV_SCHEMA_TAG: &str = "tv@1";
/// Tag of the television request vocabulary the HomeKit Bridge writes back.
pub const TV_REQUEST_SCHEMA_TAG: &str = "tv.request@1";
/// Tag of this adapter's own status thing.
pub const STATUS_SCHEMA_TAG: &str = "tv.status@1";

/// Longest free-text field any schema in this crate allows, in characters.
pub const MAX_TEXT_CHARS: usize = 256;

/// Highest HomeKit `RemoteKey` value the Bridge can write.
pub const MAX_REMOTE_KEY: u8 = 16;

/// The `media_player@1` JSON Schema, taken from the crate that owns it.
///
/// Delegating is what keeps the two adapters' registrations identical; a local copy could drift
/// and would then fail to register.
#[must_use]
pub fn media_player_json_schema() -> Value {
    wrath_adapter_media::schema::media_player_json_schema()
}

/// The `tv@1` JSON Schema.
///
/// This is the descriptor `wrath-adapter-homekit-controller` registers, reproduced exactly: the
/// same nine properties, the same bounds, and no `title`, `description`, `required` or
/// `additionalProperties` of its own. Adding any of those would make the two registrations
/// disagree and the second one fail.
#[must_use]
pub fn tv_json_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "on": { "type": "boolean" },
            "active_identifier": { "type": "integer", "minimum": 0 },
            "configured_name": { "type": "string" },
            "sleep_discovery_mode": { "type": "string" },
            "level": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
            "closed_captions": { "type": "boolean" },
            "picture_mode": { "type": "string" },
            "power_mode_selection": { "type": "string" },
            "remote_key": { "type": "string" }
        }
    })
}

/// The `tv.request@1` JSON Schema: the writes a television accepts.
///
/// Every property is optional, because a request names exactly one intent and the pure
/// [`TvRequest`](super::codec::TvRequest) refuses a payload that names more than one. No other
/// property is allowed, so a payload naming something this adapter does not understand is refused
/// by the schema as well as by the validator.
///
/// `remote_key` accepts either the HomeKit numeric key (`0..=16`) or a dialect key word, because
/// the Bridge writes the number and a flow reads more naturally with the word.
#[must_use]
pub fn tv_request_json_schema() -> Value {
    json!({
        "type": "object",
        "title": TV_REQUEST_SCHEMA_TAG,
        "description": "One request to one television: power, input selection, an application, a remote key, a volume change or an on-screen message",
        "additionalProperties": false,
        "properties": {
            "action": {
                "description": "An explicit verb; a payload names either an action or one of the fields below, never both",
                "type": "string",
                "enum": [
                    "power_on",
                    "power_off",
                    "select_input",
                    "launch_app",
                    "remote_key",
                    "volume_step",
                    "set_volume",
                    "mute",
                    "unmute",
                    "toast",
                    "pair"
                ]
            },
            "active": {
                "description": "HomeKit Active: true powers on, false powers off",
                "type": "boolean"
            },
            "on": {
                "description": "Alias of active",
                "type": "boolean"
            },
            "active_identifier": {
                "description": "HomeKit Active Identifier: the input to select",
                "type": "integer",
                "minimum": 0
            },
            "level": {
                "description": "HomeKit Brightness on a Television, read here as the output volume",
                "type": "number",
                "minimum": 0.0,
                "maximum": 1.0
            },
            "remote_key": {
                "description": "HomeKit Remote Key (0..=16) or a dialect key word",
                "type": ["integer", "string"]
            },
            "input": {
                "description": "An input name or id; only select_input accepts this",
                "type": "string",
                "maxLength": MAX_TEXT_CHARS
            },
            "app": {
                "description": "An application id; only launch_app accepts this",
                "type": "string",
                "maxLength": MAX_TEXT_CHARS
            },
            "message": {
                "description": "An on-screen message; only toast accepts this",
                "type": "string",
                "maxLength": MAX_TEXT_CHARS
            },
            "steps": {
                "description": "How many volume steps to take; only volume_step accepts this, and a negative count lowers the volume",
                "type": "integer",
                "minimum": -20,
                "maximum": 20
            },
            "code": {
                "description": "The four digits a television shows while pairing; only pair accepts this, and pair without it asks the television to show them",
                "type": "string",
                "pattern": "^[0-9]{4}$"
            }
        }
    })
}

/// The `tv.status@1` JSON Schema: this adapter's own health.
///
/// Every field is a count or a boolean the codec computed for itself, so no television can write
/// into it, and every field is required so a consumer always sees the whole picture.
#[must_use]
pub fn status_json_schema() -> Value {
    json!({
        "type": "object",
        "title": STATUS_SCHEMA_TAG,
        "description": "The television adapter's own view of its televisions, pairings and polls",
        "required": [
            "tvs",
            "observed_tvs",
            "paired_tvs",
            "inputs_known",
            "wake_packets_sent",
            "consecutive_failures",
            "last_poll_ok",
            "degraded"
        ],
        "additionalProperties": false,
        "properties": {
            "tvs": { "type": "integer", "minimum": 0 },
            "observed_tvs": { "type": "integer", "minimum": 0 },
            "paired_tvs": { "type": "integer", "minimum": 0 },
            "inputs_known": { "type": "integer", "minimum": 0 },
            "wake_packets_sent": { "type": "integer", "minimum": 0 },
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
        (TV_SCHEMA_TAG, tv_json_schema()),
        (TV_REQUEST_SCHEMA_TAG, tv_request_json_schema()),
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
            wrath_adapter_media::schema::media_player_json_schema(),
            "the shared descriptor must be reused, not copied"
        );
        assert_eq!(MEDIA_PLAYER_SCHEMA_TAG, "media_player@1");
    }

    #[test]
    fn the_tv_schema_is_the_descriptor_the_homekit_controller_registers() {
        let schema = tv_json_schema();
        assert_eq!(schema["type"], "object");

        // Exactly the nine properties the controller registers, with the same bounds.
        let properties = schema["properties"].as_object().expect("properties");
        assert_eq!(properties.len(), 9, "{properties:?}");
        for name in [
            "on",
            "active_identifier",
            "configured_name",
            "sleep_discovery_mode",
            "level",
            "closed_captions",
            "picture_mode",
            "power_mode_selection",
            "remote_key",
        ] {
            assert!(properties.contains_key(name), "{name} must be documented");
        }
        assert_eq!(properties["on"]["type"], "boolean");
        assert_eq!(properties["active_identifier"]["type"], "integer");
        assert_eq!(properties["active_identifier"]["minimum"], 0);
        assert_eq!(properties["configured_name"]["type"], "string");
        assert_eq!(properties["sleep_discovery_mode"]["type"], "string");
        assert_eq!(properties["level"]["type"], "number");
        assert_eq!(properties["level"]["minimum"], 0.0);
        assert_eq!(properties["level"]["maximum"], 1.0);
        assert_eq!(properties["closed_captions"]["type"], "boolean");
        assert_eq!(properties["picture_mode"]["type"], "string");
        assert_eq!(properties["power_mode_selection"]["type"], "string");
        assert_eq!(properties["remote_key"]["type"], "string");

        // The controller's descriptor adds nothing else, so this one must not either.
        assert_eq!(schema.as_object().expect("an object").len(), 2);
        assert!(schema.get("title").is_none());
        assert!(schema.get("description").is_none());
        assert!(schema.get("required").is_none());
        assert!(schema.get("additionalProperties").is_none());
    }

    #[test]
    fn the_request_schema_enumerates_every_action_and_refuses_anything_else() {
        let schema = tv_request_json_schema();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["properties"]["action"]["enum"],
            json!([
                "power_on",
                "power_off",
                "select_input",
                "launch_app",
                "remote_key",
                "volume_step",
                "set_volume",
                "mute",
                "unmute",
                "toast",
                "pair"
            ])
        );
        assert_eq!(
            schema["properties"]["remote_key"]["type"],
            json!(["integer", "string"])
        );
        assert_eq!(schema["properties"]["steps"]["minimum"], -20);
        assert_eq!(schema["properties"]["steps"]["maximum"], 20);
        assert_eq!(
            schema["properties"]["input"]["maxLength"],
            MAX_TEXT_CHARS as u64
        );
        assert!(
            schema.get("required").is_none(),
            "a request names exactly one intent, so no property is required"
        );
    }

    #[test]
    fn the_status_schema_requires_every_field_it_publishes() {
        let status = status_json_schema();
        assert_eq!(status["additionalProperties"], false);
        let required = status["required"].as_array().expect("required list");
        assert_eq!(required.len(), 8);
        for field in required {
            let field = field.as_str().expect("field name");
            assert!(
                status["properties"].get(field).is_some(),
                "the status schema must document {field}"
            );
        }
        assert_eq!(
            status["properties"]["last_poll_ok"]["type"],
            json!(["boolean", "null"])
        );
    }

    #[test]
    fn every_schema_is_an_object_and_survives_serialization() {
        for (tag, schema) in all_json_schemas() {
            assert_eq!(schema["type"], "object", "{tag}");
            let rendered = schema.to_string();
            let round_tripped: Value =
                serde_json::from_str(&rendered).expect("schema is valid json");
            assert_eq!(round_tripped, schema, "{tag}");
        }
        assert_eq!(all_json_schemas().len(), 4);
    }

    #[test]
    fn every_tag_is_a_valid_versioned_name() {
        for tag in [
            MEDIA_PLAYER_SCHEMA_TAG,
            TV_SCHEMA_TAG,
            TV_REQUEST_SCHEMA_TAG,
            STATUS_SCHEMA_TAG,
        ] {
            assert!(
                wrath_adapter_sdk::pure::SchemaTag::new(tag).is_ok(),
                "{tag} must be a valid versioned name"
            );
        }
    }
}
