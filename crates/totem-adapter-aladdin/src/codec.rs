//! The pure Aladdin cloud garage-door codec.
//!
//! Everything in this module is a function from values to values:
//!
//! ```text
//!   poll:      (status, bytes)          -> [ThingDelta]
//!   command:   (ThingKey, CoverPayload) -> HttpSpec
//!   reply:     (ThingKey, status, bytes) -> [ThingDelta] + response payload
//! ```
//!
//! There is no request, no runtime, no credential, no clock and no lock here. The host owns
//! all of those: it performs the [`HttpSpec`] the codec describes, injects the credential of
//! its choice, and applies the deltas that come back. The codec therefore replays exactly:
//! the same bytes always produce the same deltas, which is what the unit tests below assert.
//!
//! Door identifiers are validated at the boundary. A cloud that answers with a hostile id is
//! never turned into a key, and a key outside `doors/<single segment>` is never turned into a
//! request, so one malformed record can neither escape the adapter's owned prefix nor point
//! the request somewhere else.

use serde::{Deserialize, Serialize};

use totem_adapter_sdk::pure::{
    AlgebraError, HttpSpec, PollAdapter, SchemaTag, ThingDelta, ThingKey,
};

/// The canonical cover schema this adapter emits.
pub const COVER_SCHEMA_TAG: &str = "cover@1";

/// One door as the cloud reports it in a poll response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDoorStatus {
    /// Cloud-side door identifier.
    pub id: String,
    /// Optional human-readable label. Never used as an identifier.
    #[serde(default)]
    pub name: Option<String>,
    /// Cloud-side state word (`closed`, `open`, `opening`, `closing`, `stopped`, ...).
    pub state: String,
}

/// Body of the door-list poll response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDoorListResponse {
    /// Every door the credential can see.
    pub doors: Vec<CloudDoorStatus>,
}

/// Body of a door command request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudDoorCommandRequest {
    /// Command verb the cloud understands (`open`, `close`, `stop`).
    pub action: String,
}

/// The `cover@1` payload, in the shape the schema advertises.
///
/// Absent fields are omitted from the wire form so a fact never claims to know a position it
/// was not told.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverPayload {
    /// Normalized position: `1.0` fully open, `0.0` fully closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<f64>,
    /// Normalized tilt (unused by garage doors; rejected on command requests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tilt: Option<f64>,
    /// State word as reported, lowercased.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Requested verb, when the payload is a command rather than a state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

/// Checks that `id` is usable as the single variable path segment of a door key.
///
/// # Errors
///
/// [`AlgebraError::InvalidKey`] when the id is empty, is `.` or `..`, or contains a byte
/// outside ASCII alphanumerics, `_` and `-`.
pub fn validate_door_id(id: &str) -> Result<(), AlgebraError> {
    if id.is_empty() {
        return Err(invalid_id(id, "door id must not be empty"));
    }
    if id == "." || id == ".." {
        return Err(invalid_id(id, "door id must not be '.' or '..'"));
    }
    if !id
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
    {
        return Err(invalid_id(
            id,
            "door id may only contain ASCII alphanumerics, '_' and '-'",
        ));
    }
    Ok(())
}

/// Maps a cloud state word onto a `cover@1` payload.
///
/// `closed` is `0.0`, `open` is `1.0`, and the transitional words (`opening`, `closing`,
/// `stopped`) map to the midpoint because the cloud does not report a finer position. Any
/// other word keeps its text and reports no position at all, so an unknown state is visible
/// downstream instead of being guessed.
#[must_use]
pub fn door_status_to_cover(status: &str) -> CoverPayload {
    let state = status.to_ascii_lowercase();
    let position = match state.as_str() {
        "closed" => Some(0.0),
        "open" => Some(1.0),
        "opening" | "closing" | "stopped" => Some(0.5),
        _ => None,
    };

    CoverPayload {
        position,
        tilt: None,
        state: Some(state),
        action: None,
    }
}

/// Resolves a `cover@1` request payload into a cloud command verb.
///
/// Garage doors have no tilt actuator, so any `tilt` field is rejected rather than silently
/// dropped. When `position` is supplied it must be finite and within `0.0..=1.0`, mapping
/// `>= 0.5` to `open` and `< 0.5` to `close`. When both `action` and `position` are supplied,
/// they must agree (`open` requires `position >= 0.5`; `close` requires `position < 0.5`) so an
/// ambiguous Critical command never actuates the door unexpectedly.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the payload supplies `tilt`, names no verb,
/// names an unknown verb, carries an out-of-range/non-finite position, or contradicts itself.
pub fn cover_request_to_action(cmd: &CoverPayload) -> Result<&'static str, AlgebraError> {
    if let Some(tilt) = cmd.tilt {
        return Err(unsupported(format!(
            "garage door covers do not support tilt actuation (got tilt={tilt})"
        )));
    }

    let position_verb = if let Some(position) = cmd.position {
        if !position.is_finite() || !(0.0..=1.0).contains(&position) {
            return Err(unsupported(format!(
                "cover position must be a finite number within 0.0..=1.0, got {position}"
            )));
        }
        Some(if position >= 0.5 { "open" } else { "close" })
    } else {
        None
    };

    if let Some(action) = cmd.action.as_deref() {
        let verb = action.to_ascii_lowercase();
        let resolved = match verb.as_str() {
            "open" => "open",
            "close" => "close",
            "stop" => "stop",
            other => {
                return Err(unsupported(format!(
                    "unsupported cover action '{other}'; expected open, close, or stop"
                )));
            }
        };
        if let Some(pos_verb) = position_verb {
            if resolved != "stop" && pos_verb != resolved {
                return Err(unsupported(format!(
                    "contradictory cover command: action '{resolved}' conflicts with position implying '{pos_verb}'"
                )));
            }
        }
        return Ok(resolved);
    }

    if let Some(verb) = position_verb {
        return Ok(verb);
    }

    Err(unsupported(
        "cover@1 request must specify either 'action' (open/close/stop) or 'position' (0.0..=1.0)",
    ))
}

/// The pure Aladdin codec: a zero-sized value implementing [`PollAdapter`].
///
/// It holds no state of its own. Everything a poll learns is expressed as deltas, which is why
/// the associated [`State`](PollAdapter::State) is the unit type.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AladdinCodec;

impl AladdinCodec {
    /// Creates the codec.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl PollAdapter for AladdinCodec {
    type State = ();
    type Command = CoverPayload;

    fn poll_spec(&self) -> HttpSpec {
        HttpSpec::get("/v1/doors")
    }

    fn decode_poll(
        &self,
        _state: &Self::State,
        status: u16,
        body: &[u8],
    ) -> Result<((), Vec<ThingDelta>), AlgebraError> {
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("HTTP {status}"),
            });
        }

        let list: CloudDoorListResponse =
            serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                message: err.to_string(),
            })?;

        let mut deltas = Vec::new();
        for door in list.doors {
            if validate_door_id(&door.id).is_err() {
                continue;
            }
            let key = ThingKey::new(format!("doors/{}", door.id))?;
            deltas.push(ThingDelta::Upsert {
                key,
                schemas: vec![SchemaTag::new(COVER_SCHEMA_TAG)?],
                state: cover_value(&door.state)?,
            });
        }

        Ok(((), deltas))
    }

    fn encode_command(
        &self,
        _state: &Self::State,
        key: &ThingKey,
        cmd: Self::Command,
    ) -> Result<HttpSpec, AlgebraError> {
        let id = door_id_from_key(key)?;
        validate_door_id(id).map_err(|_| AlgebraError::UnknownThing { key: key.clone() })?;

        let action = cover_request_to_action(&cmd)?;
        HttpSpec::post_json(
            format!("/v1/doors/{id}/command"),
            &CloudDoorCommandRequest {
                action: action.to_string(),
            },
        )
    }

    fn decode_command_response(
        &self,
        _state: &Self::State,
        key: &ThingKey,
        status: u16,
        body: &[u8],
    ) -> Result<((), Vec<ThingDelta>, Option<serde_json::Value>), AlgebraError> {
        if !(200..300).contains(&status) {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("HTTP {status}"),
            });
        }

        let door: CloudDoorStatus =
            serde_json::from_slice(body).map_err(|err| AlgebraError::Decode {
                message: err.to_string(),
            })?;

        let known = validate_door_id(&door.id).is_ok()
            && ThingKey::new(format!("doors/{}", door.id)).ok().as_ref() == Some(key);
        if !known {
            return Err(AlgebraError::UnknownThing { key: key.clone() });
        }

        let cover = cover_value(&door.state)?;
        let delta = ThingDelta::Upsert {
            key: key.clone(),
            schemas: vec![SchemaTag::new(COVER_SCHEMA_TAG)?],
            state: cover.clone(),
        };

        Ok(((), vec![delta], Some(cover)))
    }
}

/// Builds the JSON state value for one cover payload.
fn cover_value(status: &str) -> Result<serde_json::Value, AlgebraError> {
    serde_json::to_value(door_status_to_cover(status)).map_err(|err| AlgebraError::Encode {
        message: err.to_string(),
    })
}

/// Extracts the single door id segment from a key of the form `doors/<id>`.
fn door_id_from_key(key: &ThingKey) -> Result<&str, AlgebraError> {
    let segments = key.segments();
    match segments.as_slice() {
        ["doors", id] => Ok(*id),
        _ => Err(AlgebraError::UnknownThing { key: key.clone() }),
    }
}

fn invalid_id(id: &str, reason: &str) -> AlgebraError {
    AlgebraError::InvalidKey {
        key: id.to_string(),
        reason: reason.to_string(),
    }
}

fn unsupported(message: impl Into<String>) -> AlgebraError {
    AlgebraError::UnsupportedCommand {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One recorded list response, replayed by several tests.
    const POLL_FIXTURE: &[u8] = br#"{
        "doors": [
            {"id": "bay-1", "name": "Main", "state": "closed"},
            {"id": "bay-2", "state": "Opening"},
            {"id": "bay-3", "state": "open"},
            {"id": "bay-4", "state": "stopped"},
            {"id": "bay-5", "state": "closing"},
            {"id": "bay-6", "state": "jammed"},
            {"id": "../escape", "state": "open"},
            {"id": "bad.id", "state": "open"},
            {"id": "", "state": "open"},
            {"id": "plus+", "state": "open"}
        ]
    }"#;

    fn key(raw: &str) -> ThingKey {
        ThingKey::new(raw).expect("test key is valid")
    }

    fn command(action: Option<&str>, position: Option<f64>, tilt: Option<f64>) -> CoverPayload {
        CoverPayload {
            position,
            tilt,
            state: None,
            action: action.map(str::to_string),
        }
    }

    fn upserts(deltas: &[ThingDelta]) -> Vec<(String, serde_json::Value)> {
        deltas
            .iter()
            .filter_map(|delta| match delta {
                ThingDelta::Upsert { key, state, .. } => {
                    Some((key.as_str().to_string(), state.clone()))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn poll_fixture_replays_to_identical_deltas() {
        let codec = AladdinCodec::new();
        let ((), first) = codec
            .decode_poll(&(), 200, POLL_FIXTURE)
            .expect("valid poll");
        let ((), second) = codec
            .decode_poll(&(), 200, POLL_FIXTURE)
            .expect("the same bytes decode again");

        assert_eq!(first, second, "the codec is a function: replay is exact");
        assert_eq!(
            upserts(&first),
            vec![
                (
                    "doors/bay-1".to_string(),
                    serde_json::json!({"position": 0.0, "state": "closed"})
                ),
                (
                    "doors/bay-2".to_string(),
                    serde_json::json!({"position": 0.5, "state": "opening"})
                ),
                (
                    "doors/bay-3".to_string(),
                    serde_json::json!({"position": 1.0, "state": "open"})
                ),
                (
                    "doors/bay-4".to_string(),
                    serde_json::json!({"position": 0.5, "state": "stopped"})
                ),
                (
                    "doors/bay-5".to_string(),
                    serde_json::json!({"position": 0.5, "state": "closing"})
                ),
                (
                    "doors/bay-6".to_string(),
                    serde_json::json!({"state": "jammed"})
                ),
            ],
            "only well-formed ids become things, and unknown states claim no position"
        );
    }

    #[test]
    fn poll_carries_the_cover_schema_on_every_delta() {
        let codec = AladdinCodec;
        let (_, deltas) = codec
            .decode_poll(&(), 200, POLL_FIXTURE)
            .expect("valid poll");
        for delta in &deltas {
            match delta {
                ThingDelta::Upsert { schemas, .. } => assert_eq!(
                    schemas,
                    &vec![SchemaTag::new(COVER_SCHEMA_TAG).expect("schema tag")]
                ),
                other => panic!("poll only upserts: {other:?}"),
            }
        }
    }

    #[test]
    fn poll_rejects_non_2xx_and_malformed_bodies() {
        let codec = AladdinCodec;

        for status in [0, 199, 300, 404, 503] {
            match codec.decode_poll(&(), status, b"{}") {
                Err(AlgebraError::UnexpectedStatus {
                    status: seen,
                    message,
                }) => {
                    assert_eq!(seen, status);
                    assert!(message.contains(&status.to_string()));
                }
                other => panic!("status {status} must be rejected, got {other:?}"),
            }
        }

        assert!(matches!(
            codec.decode_poll(&(), 200, b"not json"),
            Err(AlgebraError::Decode { .. })
        ));
        assert!(matches!(
            codec.decode_poll(&(), 200, br#"{"doors": {}}"#),
            Err(AlgebraError::Decode { .. })
        ));
        assert!(matches!(
            codec.decode_poll(&(), 204, b""),
            Err(AlgebraError::Decode { .. })
        ));
    }

    #[test]
    fn door_ids_that_are_not_one_safe_segment_are_rejected() {
        for id in ["bay-1", "BAY_1", "9", "a-b_c"] {
            assert!(validate_door_id(id).is_ok(), "{id} should be accepted");
        }
        for id in [
            "",
            ".",
            "..",
            "../escape",
            "bay/1",
            "bad.id",
            "plus+",
            "bay 1",
            "bay\n1",
            "caf\u{e9}",
        ] {
            match validate_door_id(id) {
                Err(AlgebraError::InvalidKey { key, .. }) => assert_eq!(key, id),
                other => panic!("{id:?} must be rejected, got {other:?}"),
            }
        }
    }

    #[test]
    fn status_words_map_to_normalized_covers() {
        assert_eq!(
            door_status_to_cover("closed"),
            CoverPayload {
                position: Some(0.0),
                tilt: None,
                state: Some("closed".to_string()),
                action: None,
            }
        );
        assert_eq!(door_status_to_cover("OPEN").position, Some(1.0));
        assert_eq!(door_status_to_cover("OPEN").state.as_deref(), Some("open"));
        for word in ["opening", "closing", "stopped", "CLOSING"] {
            let cover = door_status_to_cover(word);
            assert_eq!(cover.position, Some(0.5), "{word}");
            assert_eq!(cover.tilt, None);
            assert_eq!(cover.action, None);
        }
        let unknown = door_status_to_cover("Jammed");
        assert_eq!(unknown.position, None);
        assert_eq!(unknown.state.as_deref(), Some("jammed"));
    }

    #[test]
    fn actions_are_resolved_case_insensitively() {
        for action in ["open", "OPEN", "Open"] {
            assert_eq!(
                cover_request_to_action(&command(Some(action), None, None)),
                Ok("open")
            );
        }
        assert_eq!(
            cover_request_to_action(&command(Some("close"), None, None)),
            Ok("close")
        );
        assert_eq!(
            cover_request_to_action(&command(Some("STOP"), None, None)),
            Ok("stop")
        );

        for action in ["explode", "", "open all", "stop!"] {
            assert!(matches!(
                cover_request_to_action(&command(Some(action), None, None)),
                Err(AlgebraError::UnsupportedCommand { .. })
            ));
        }
    }

    #[test]
    fn positions_are_normalized_and_out_of_range_positions_are_rejected() {
        for (position, expected) in [
            (0.0, "close"),
            (0.49, "close"),
            (0.5, "open"),
            (1.0, "open"),
        ] {
            assert_eq!(
                cover_request_to_action(&command(None, Some(position), None)),
                Ok(expected),
                "position {position}"
            );
        }

        for position in [-0.1, 1.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(matches!(
                cover_request_to_action(&command(None, Some(position), None)),
                Err(AlgebraError::UnsupportedCommand { .. })
            ));
        }
    }

    #[test]
    fn tilt_and_contradictory_or_unknown_fields_reject_the_request() {
        for tilt in [0.0, 0.5, 1.0, -0.01, 1.01, f64::NAN, f64::INFINITY] {
            assert!(
                matches!(
                    cover_request_to_action(&command(Some("open"), None, Some(tilt))),
                    Err(AlgebraError::UnsupportedCommand { .. })
                ),
                "tilt {tilt} must be rejected before any request exists"
            );
        }

        // Contradictory or out-of-range position paired with an action is rejected.
        assert!(matches!(
            cover_request_to_action(&command(Some("open"), Some(0.0), None)),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
        assert!(matches!(
            cover_request_to_action(&command(Some("close"), Some(1.0), None)),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
        assert!(matches!(
            cover_request_to_action(&command(Some("open"), Some(5.0), None)),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
        assert_eq!(
            cover_request_to_action(&command(Some("open"), Some(1.0), None)),
            Ok("open")
        );
        assert_eq!(
            cover_request_to_action(&command(Some("close"), Some(0.0), None)),
            Ok("close")
        );

        // Typos in field names fail deserialization instead of actuating on another field.
        assert!(
            serde_json::from_str::<CoverPayload>(r#"{"Action":"close","position":1.0}"#).is_err()
        );
    }

    #[test]
    fn a_payload_without_verb_or_position_is_unsupported() {
        assert!(matches!(
            cover_request_to_action(&command(None, None, None)),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
        let state_only = CoverPayload {
            position: None,
            tilt: None,
            state: Some("open".to_string()),
            action: None,
        };
        assert!(matches!(
            cover_request_to_action(&state_only),
            Err(AlgebraError::UnsupportedCommand { .. })
        ));
    }

    #[test]
    fn encode_command_emits_a_validated_relative_post() {
        let codec = AladdinCodec;
        let spec = codec
            .encode_command(&(), &key("doors/bay-1"), command(Some("open"), None, None))
            .expect("command encodes");

        assert_eq!(spec.relative_path, "/v1/doors/bay-1/command");
        assert_eq!(spec.method.as_str(), "POST");
        assert_eq!(
            spec.body.as_deref(),
            Some(br#"{"action":"open"}"#.as_slice())
        );
        spec.validate().expect("the host will accept this spec");

        let from_position = codec
            .encode_command(&(), &key("doors/bay-1"), command(None, Some(0.9), None))
            .expect("position command encodes");
        assert_eq!(
            from_position.body.as_deref(),
            Some(br#"{"action":"open"}"#.as_slice())
        );
        from_position.validate().expect("valid spec");
    }

    #[test]
    fn commands_for_keys_this_adapter_does_not_own_are_rejected() {
        let codec = AladdinCodec;
        for raw in [
            "elsewhere/bay-1",
            "doors/bay-1/extra",
            "doors/bad.id",
            "doors",
        ] {
            let foreign = key(raw);
            match codec.encode_command(&(), &foreign, command(Some("open"), None, None)) {
                Err(AlgebraError::UnknownThing { key: rejected }) => assert_eq!(rejected, foreign),
                other => panic!("{raw} must be rejected, got {other:?}"),
            }
        }
    }

    #[test]
    fn command_response_is_correlated_and_normalized() {
        let codec = AladdinCodec;
        let door = key("doors/bay-1");
        let body = br#"{"id":"bay-1","name":"Main","state":"open"}"#;

        let ((), deltas, payload) = codec
            .decode_command_response(&(), &door, 200, body)
            .expect("valid command response");
        assert_eq!(
            upserts(&deltas),
            vec![(
                "doors/bay-1".to_string(),
                serde_json::json!({"position": 1.0, "state": "open"})
            )]
        );
        assert_eq!(
            payload,
            Some(serde_json::json!({"position": 1.0, "state": "open"}))
        );

        // Replay: the same reply produces the same values.
        assert_eq!(
            codec.decode_command_response(&(), &door, 200, body),
            Ok(((), deltas, payload))
        );
    }

    #[test]
    fn command_response_for_another_door_is_rejected() {
        let codec = AladdinCodec;
        let requested = key("doors/bay-1");
        for body in [
            br#"{"id":"bay-2","state":"open"}"#.as_slice(),
            br#"{"id":"../escape","state":"open"}"#.as_slice(),
            br#"{"id":"","state":"open"}"#.as_slice(),
        ] {
            match codec.decode_command_response(&(), &requested, 200, body) {
                Err(AlgebraError::UnknownThing { key: rejected }) => {
                    assert_eq!(rejected, requested);
                }
                other => panic!("mismatched reply must be rejected, got {other:?}"),
            }
        }
    }

    #[test]
    fn command_response_rejects_non_2xx_and_malformed_bodies() {
        let codec = AladdinCodec;
        let door = key("doors/bay-1");

        match codec.decode_command_response(&(), &door, 401, b"") {
            Err(AlgebraError::UnexpectedStatus { status, .. }) => assert_eq!(status, 401),
            other => panic!("401 must be rejected, got {other:?}"),
        }
        assert!(matches!(
            codec.decode_command_response(&(), &door, 200, b"<html>"),
            Err(AlgebraError::Decode { .. })
        ));
    }

    #[test]
    fn every_emitted_spec_is_safe_for_the_host() {
        let codec = AladdinCodec;

        let poll = codec.poll_spec();
        assert_eq!(poll.relative_path, "/v1/doors");
        assert_eq!(poll.method.as_str(), "GET");
        poll.validate().expect("poll spec is safe");

        for id in ["bay-1", "BAY_2", "9"] {
            for cmd in [
                command(Some("open"), None, None),
                command(Some("close"), None, None),
                command(Some("stop"), None, None),
                command(None, Some(0.0), None),
                command(None, Some(1.0), None),
            ] {
                let spec = codec
                    .encode_command(&(), &key(&format!("doors/{id}")), cmd)
                    .expect("command encodes");
                spec.validate()
                    .unwrap_or_else(|err| panic!("spec for {id} is not host-safe: {err}"));
                assert!(!spec.relative_path.contains("://"));
                assert!(spec.relative_path.starts_with("/v1/doors/"));
            }
        }
    }

    #[test]
    fn cover_payload_serializes_only_what_it_knows() {
        let empty = serde_json::to_value(CoverPayload::default()).expect("serializes");
        assert_eq!(empty, serde_json::json!({}));

        let closed = serde_json::to_value(door_status_to_cover("closed")).expect("serializes");
        assert_eq!(
            closed,
            serde_json::json!({"position": 0.0, "state": "closed"})
        );

        let parsed: CoverPayload =
            serde_json::from_value(serde_json::json!({"action": "Open"})).expect("deserializes");
        assert_eq!(parsed.action.as_deref(), Some("Open"));
        assert_eq!(parsed.position, None);
    }
}
