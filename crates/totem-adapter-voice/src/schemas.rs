//! Versioned voice schemas, typed payloads and the validation helpers every voice stage uses.
//!
//! Five schemas are declared here and registered by the adapters that speak them:
//!
//! | Schema | Emitted by | `retained` | `ephemeral` | Payload |
//! | --- | --- | --- | --- | --- |
//! | `voice.wake@1` | [`satellite`](crate::satellite) | false | **true** | [`VoiceWake`] |
//! | `voice.transcript@1` | [`stt`](crate::stt) | false | **true** | [`VoiceTranscript`] |
//! | `voice.transcript.retained@1` | [`stt`](crate::stt) (opt-in only) | false | false | [`RetainedVoiceTranscript`] |
//! | `voice.intent@1` | [`intent`](crate::intent) | false | **true** | [`VoiceIntent`] |
//! | `voice.reply@1` | [`tts`](crate::tts) | false | **true** | [`VoiceReply`] |
//!
//! # Why every voice schema except the explicit opt-in is ephemeral
//!
//! [Invariant 11 of `research/PRIMITIVES.md`](../../../../research/PRIMITIVES.md) splits
//! sensitive data into two labels: `ephemeral` means live only and is never delivered to a
//! storage subscriber, and `private` means never delivered to an LLM adapter unless a grant
//! names the schema. `totem-core` enforces the `ephemeral` half as a hard invariant: an
//! `ephemeral` schema is *always* denied to a `SubscriberClass::Storage` or
//! `SubscriberClass::Agent` principal, even when that principal holds a `Receive /**` grant.
//!
//! What a person says in their own kitchen is the most private data a home produces, and a
//! transcript is a verbatim record of it. So the live pipeline is ephemeral end to end:
//! `voice.wake@1`, `voice.transcript@1`, `voice.intent@1` and `voice.reply@1` are all
//! registered `ephemeral`, and nothing in the default install can record or replay them.
//! Keeping a transcript is therefore a decision a user has to make on purpose, which is why
//! `voice.transcript.retained@1` exists as a *separate*, non-ephemeral schema: it is never
//! emitted unless the operator opts in, it needs its own `Emit` grant, and a subscriber that
//! wants it needs its own `Receive` grant naming that schema. Nothing about the live pipeline
//! changes when it is granted.
//!
//! # Why the actuation payload carries no words, no speaker and no hash
//!
//! [`VoiceIntent`] and [`VoiceActuation`] deliberately do **not** carry the transcript text.
//! [`VoiceActuation`] is reduced to `{ action, wake_id }`: it is the payload of a request sent
//! under the *target's own* request schema, which is normally a storable schema, so it carries
//! only what the target needs to act. The audit record — the speaker claim, the route, the
//! reason and the target path — lives in the `ephemeral` `voice.intent@1` event, which a
//! storage or agent subscriber can never receive. The two are **not** linked by `caused_by`:
//! a request is derived from the *transcript* event, so its `caused_by` points at the transcript
//! and [`VoiceIntent`] carries no correlation id at all. What joins them is the `wake_id` both
//! carry and the `trace_id` the bus copies along the causal chain, so an audit reader matches a
//! `voice.intent@1` to its request by `wake_id` and `trace_id`.
//!
//! An earlier revision carried an unsalted SHA-256 digest of the normalised utterance here.
//! That was removed: the matcher grammar is a small enumerable set of phrases, so a digest of a
//! spoken command is trivially reversible by enumerating the grammar, and it therefore proved
//! nothing about privacy while putting a stable fingerprint of a private utterance on a
//! storable schema.
//!
//! # The actuation payload shape is the target's contract
//!
//! A target adapter that wants voice control must accept the [`VoiceActuation`] shape
//! (`{ "action": {...}, "wake_id": "<uuid>" }`) under its own request schema. `totem-core` does
//! **not** validate an event payload against the `json_schema` of the schema it is emitted
//! under: registration and emission only check that the schema name is registered and that the
//! emitter holds the right grant. Nothing in core or in this crate enforces that a target's
//! `json_schema` matches [`VoiceActuation`].
//!
//! # The one gap: the agent fallback request is not ephemeral
//!
//! The optional agent fallback (see [`crate::intent`]) sends the verbatim transcript as the
//! payload of a request on an operator-chosen request schema. That schema is **not** ephemeral
//! and cannot be made ephemeral: `totem-core` denies every `ephemeral` schema to
//! `SubscriberClass::Agent` principals, which is the class the fallback exists to talk to.
//! Invariant 11 also defines a `private` label — never delivered to an LLM unless a grant names
//! the schema — but `totem-core` does not implement one, so nothing in core stops a Recorder
//! granted the fallback's path and schema from storing the utterance. That is a deliberate,
//! documented gap that needs a decision record and a core change; in this crate the fallback is
//! refused unless the operator sets
//! [`crate::intent::AgentFallbackConfig::allow_transcript_disclosure`].
//!
//! # Audio never rides the bus
//!
//! [Invariant 10 of `research/PRIMITIVES.md`](../../../../research/PRIMITIVES.md) says an event
//! carries a handle id for an out-of-band stream, never a usable token or URL. [`VoiceWake`] and
//! [`VoiceReply`] therefore carry an [`AudioStreamHandle`] whose bytes live in the bounded
//! in-process clip store owned by the satellite adapter; the handle is redeemed, not carried.
//!
//! # Typed schemas
//!
//! The five payload types that are bus payloads ([`VoiceWake`], [`VoiceTranscript`],
//! [`RetainedVoiceTranscript`], [`VoiceIntent`], [`VoiceReply`]) implement
//! [`TypedSchema`], so an adapter can register and emit them with the SDK's typed helpers.
//! The remaining types deliberately do not: [`AudioStreamHandle`], [`SpeakerClaim`],
//! [`SpeakerTrust`], [`IntentAction`], [`IntentRoute`], [`CoverCommand`] and [`ActuateVerb`]
//! are components of those payloads rather than payloads of their own, and [`VoiceActuation`]
//! is a request payload a caller submits under a schema the target thing already accepts —
//! giving it a schema of its own would mean registering one more schema, which needs a grant
//! and a decision record, and `totem-core` rejects unregistered schemas.
//!
//! # Validation
//!
//! Every string that arrives from a satellite, a speech backend or the bus is validated before
//! use: length caps (the `MAX_*` constants below), ASCII allowlists, no control characters, and
//! no path that has not parsed as a [`totem_adapter_sdk::totem_core::Path`]. Validation **rejects**; it never
//! truncates a value into a security decision. Every payload type exposes
//! [`validate()`](VoiceWake::validate) returning [`VoiceError::InvalidPayload`], and the four
//! types a handler parses straight off the bus ([`VoiceWake`], [`VoiceTranscript`],
//! [`RetainedVoiceTranscript`], [`VoiceIntent`]) use `deny_unknown_fields` so an unexpected key
//! is an error rather than silently ignored data.
//!
//! # Clean room
//!
//! Nothing here is copied from another project; the payload shapes are Totem's own.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use totem_adapter_sdk::TypedSchema;
use totem_adapter_sdk::totem_core::{Path, SafetyClass, Schema, SchemaName};
use uuid::Uuid;

use crate::error::{VoiceError, VoiceResult};

/// Canonical name of the wake-word detection schema, `voice.wake@1`.
pub const VOICE_WAKE_SCHEMA: &str = "voice.wake@1";
/// Canonical name of the ephemeral transcript schema, `voice.transcript@1`.
pub const VOICE_TRANSCRIPT_SCHEMA: &str = "voice.transcript@1";
/// Canonical name of the explicit opt-in transcript schema, `voice.transcript.retained@1`.
pub const VOICE_TRANSCRIPT_RETAINED_SCHEMA: &str = "voice.transcript.retained@1";
/// Canonical name of the intent decision schema, `voice.intent@1`.
pub const VOICE_INTENT_SCHEMA: &str = "voice.intent@1";
/// Canonical name of the spoken reply schema, `voice.reply@1`.
pub const VOICE_REPLY_SCHEMA: &str = "voice.reply@1";

/// Maximum number of characters in a transcript, so one utterance can never be an unbounded
/// allocation or an unbounded event payload.
pub const MAX_TRANSCRIPT_CHARS: usize = 4_000;
/// Maximum number of bytes in any sanitised text or transcript, bounding work before any
/// character is inspected.
pub const MAX_TRANSCRIPT_BYTES: usize = 16_384;
/// Maximum number of characters in a spoken reply.
pub const MAX_REPLY_CHARS: usize = 1_000;
/// Maximum number of characters in a normalised utterance handed to the matcher or to the
/// agent fallback.
pub const MAX_UTTERANCE_CHARS: usize = 512;
/// Maximum number of characters in a short human label (wake word, voice name, reason).
pub const MAX_LABEL_LEN: usize = 64;
/// Maximum number of characters in a room slug.
pub const MAX_ROOM_LEN: usize = 64;
/// Maximum number of characters in a wake word.
pub const MAX_WAKE_WORD_LEN: usize = 64;
/// Maximum number of characters in a language tag such as `en` or `en-GB`.
pub const MAX_LANGUAGE_LEN: usize = 16;
/// Maximum number of characters in a `Query` question slug.
pub const MAX_QUESTION_LEN: usize = 64;
/// Maximum number of characters in a claimed principal path.
pub const MAX_PRINCIPAL_LEN: usize = 128;
/// Maximum number of segments in a claimed principal path (Invariant 12: about 16 at most).
pub const MAX_PRINCIPAL_SEGMENTS: usize = 16;
/// Maximum number of characters in a satellite path.
pub const MAX_SATELLITE_PATH_LEN: usize = 256;
/// Maximum number of characters in an audio clip encoding kind.
pub const MAX_AUDIO_KIND_LEN: usize = 32;
/// Lowest accepted audio sample rate in hertz.
pub const MIN_SAMPLE_RATE_HZ: u32 = 8_000;
/// Highest accepted audio sample rate in hertz.
pub const MAX_SAMPLE_RATE_HZ: u32 = 192_000;
/// Highest accepted audio channel count.
pub const MAX_CHANNELS: u8 = 8;

/// Validates one `satellite_path` carried as data in a voice payload.
///
/// Every voice stage emits its own `Fact`s on a Thing it owns (Invariant 1, the owner-fact rule),
/// so the waking satellite travels in the payload instead of being read off the event's path.
/// The bound and the path grammar are the same ones [`VoiceReply::satellite_path`] has always
/// enforced.
fn validate_satellite_path(satellite_path: &str) -> VoiceResult<()> {
    if satellite_path.chars().count() > MAX_SATELLITE_PATH_LEN {
        return Err(VoiceError::InvalidPayload(format!(
            "satellite_path must be at most {MAX_SATELLITE_PATH_LEN} characters"
        )));
    }
    Path::new(satellite_path).map_err(|err| {
        VoiceError::InvalidPayload(format!("satellite_path is not a valid path: {err}"))
    })?;
    Ok(())
}

/// Parses one of the static voice schema names.
///
/// The five literals above all satisfy `SchemaName`'s `name@major` grammar, so the error arm is
/// unreachable; it returns a reserved core schema name instead of panicking because this crate
/// never panics. Choosing a reserved name is deliberate: a mistyped literal would then collide
/// with a built-in descriptor and fail loudly at schema registration rather than silently
/// registering a wrong name. `tests` pins every name to its literal.
fn static_schema_name(raw: &str) -> SchemaName {
    SchemaName::parse(raw).unwrap_or_else(|_| SchemaName::grant_ask())
}

/// Canonical [`SchemaName`] for `voice.wake@1`.
pub fn voice_wake() -> SchemaName {
    static_schema_name(VOICE_WAKE_SCHEMA)
}

/// Canonical [`SchemaName`] for `voice.transcript@1`.
pub fn voice_transcript() -> SchemaName {
    static_schema_name(VOICE_TRANSCRIPT_SCHEMA)
}

/// Canonical [`SchemaName`] for `voice.transcript.retained@1`.
pub fn voice_transcript_retained() -> SchemaName {
    static_schema_name(VOICE_TRANSCRIPT_RETAINED_SCHEMA)
}

/// Canonical [`SchemaName`] for `voice.intent@1`.
pub fn voice_intent() -> SchemaName {
    static_schema_name(VOICE_INTENT_SCHEMA)
}

/// Canonical [`SchemaName`] for `voice.reply@1`.
pub fn voice_reply() -> SchemaName {
    static_schema_name(VOICE_REPLY_SCHEMA)
}

/// JSON Schema body shared by every payload that carries an [`AudioStreamHandle`].
fn audio_handle_json() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["handle_id", "kind", "sample_rate_hz", "channels", "expires_at"],
        "properties": {
            "handle_id": { "type": "string", "format": "uuid" },
            "kind": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_AUDIO_KIND_LEN,
                "pattern": "^[a-z0-9_]+$"
            },
            "sample_rate_hz": {
                "type": "integer",
                "minimum": MIN_SAMPLE_RATE_HZ,
                "maximum": MAX_SAMPLE_RATE_HZ
            },
            "channels": { "type": "integer", "minimum": 1, "maximum": MAX_CHANNELS },
            "expires_at": { "type": "string", "format": "date-time" }
        }
    })
}

/// JSON Schema body shared by every payload that carries a [`SpeakerClaim`].
fn speaker_claim_json() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["trust"],
        "properties": {
            "claimed_principal": {
                "type": ["string", "null"],
                "maxLength": MAX_PRINCIPAL_LEN,
                "pattern": "^(/[a-z0-9_-]+){1,16}$"
            },
            "trust": { "type": "string", "enum": ["verified", "unverified"] },
            "confidence": { "type": ["number", "null"], "minimum": 0.0, "maximum": 1.0 }
        }
    })
}

/// JSON Schema body for the tagged [`IntentAction`] union.
fn intent_action_json() -> Value {
    json!({
        "type": "object",
        "required": ["type"],
        "properties": {
            "type": {
                "type": "string",
                "enum": ["switch", "brightness", "cover", "lock", "query"]
            }
        },
        "oneOf": [
            {
                "required": ["type", "on"],
                "properties": {
                    "type": { "const": "switch" },
                    "on": { "type": "boolean" }
                }
            },
            {
                "required": ["type", "level"],
                "properties": {
                    "type": { "const": "brightness" },
                    "level": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
                }
            },
            {
                "required": ["type", "command"],
                "properties": {
                    "type": { "const": "cover" },
                    "command": { "type": "string", "enum": ["open", "close", "stop"] }
                }
            },
            {
                "required": ["type", "locked"],
                "properties": {
                    "type": { "const": "lock" },
                    "locked": { "type": "boolean" }
                }
            },
            {
                "required": ["type", "question"],
                "properties": {
                    "type": { "const": "query" },
                    "question": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_QUESTION_LEN,
                        "pattern": "^[a-z_]+$"
                    }
                }
            }
        ]
    })
}

/// Descriptor for `voice.wake@1`: non-retained, **ephemeral**, `SafetyClass::Standard`.
pub fn voice_wake_schema() -> Schema {
    Schema::new(
        voice_wake(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["wake_id", "room", "wake_word", "audio", "speaker", "detected_at"],
            "properties": {
                "wake_id": { "type": "string", "format": "uuid" },
                "room": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_ROOM_LEN,
                    "pattern": "^[a-z0-9_-]+$"
                },
                "wake_word": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_WAKE_WORD_LEN
                },
                "audio": audio_handle_json(),
                "speaker": speaker_claim_json(),
                "detected_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    // Invariant 11: the audio a wake refers to is a private conversation, so this schema is
    // live-only and totem-core denies it to Storage and Agent subscribers regardless of grants.
    .with_ephemeral(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Wake-word detection on one satellite with an out-of-band audio handle (ephemeral: the \
         audio of a private conversation is live-only, so it never reaches a storage or agent \
         subscriber)",
    )
}

/// Descriptor for `voice.transcript@1`: non-retained, **ephemeral**, `SafetyClass::Standard`.
pub fn voice_transcript_schema() -> Schema {
    Schema::new(
        voice_transcript(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "wake_id",
                "satellite_path",
                "text",
                "speaker",
                "audio_handle_id",
                "transcribed_at"
            ],
            "properties": {
                "wake_id": { "type": "string", "format": "uuid" },
                "satellite_path": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_SATELLITE_PATH_LEN
                },
                "text": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_TRANSCRIPT_CHARS
                },
                "confidence": { "type": ["number", "null"], "minimum": 0.0, "maximum": 1.0 },
                "language": {
                    "type": ["string", "null"],
                    "minLength": 1,
                    "maxLength": MAX_LANGUAGE_LEN,
                    "pattern": "^[a-zA-Z_-]+$"
                },
                "speaker": speaker_claim_json(),
                "audio_handle_id": { "type": "string", "format": "uuid" },
                "transcribed_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    // Invariant 11: a transcript is the verbatim record of what someone said, so it is live-only
    // by default and never reaches a Recorder or an LLM.
    .with_ephemeral(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Speech-to-text result for one wake (ephemeral: a transcript is a verbatim record of a \
         private conversation, so it is live-only and never reaches a storage or agent subscriber \
         unless the operator opts in to voice.transcript.retained@1)",
    )
}

/// Descriptor for `voice.transcript.retained@1`: non-retained, **not** ephemeral,
/// `SafetyClass::Standard`.
///
/// This is the explicit opt-in copy of a transcript. It exists so that a user who deliberately
/// wants history or analysis can grant it, and it is never emitted otherwise.
pub fn voice_transcript_retained_schema() -> Schema {
    Schema::new(
        voice_transcript_retained(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["transcript"],
            "properties": {
                "transcript": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": [
                        "wake_id",
                        "satellite_path",
                        "text",
                        "speaker",
                        "audio_handle_id",
                        "transcribed_at"
                    ],
                    "properties": {
                        "wake_id": { "type": "string", "format": "uuid" },
                        "satellite_path": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_SATELLITE_PATH_LEN
                        },
                        "text": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": MAX_TRANSCRIPT_CHARS
                        },
                        "confidence": {
                            "type": ["number", "null"],
                            "minimum": 0.0,
                            "maximum": 1.0
                        },
                        "language": {
                            "type": ["string", "null"],
                            "minLength": 1,
                            "maxLength": MAX_LANGUAGE_LEN,
                            "pattern": "^[a-zA-Z_-]+$"
                        },
                        "speaker": speaker_claim_json(),
                        "audio_handle_id": { "type": "string", "format": "uuid" },
                        "transcribed_at": { "type": "string", "format": "date-time" }
                    }
                }
            }
        }),
    )
    .with_retained(false)
    // Deliberately NOT ephemeral: this schema is the user's explicit consent to keep a
    // transcript, and it still needs its own Emit grant and its own Receive grant.
    .with_ephemeral(false)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Explicit opt-in copy of a voice transcript for a separately granted storage or agent \
         subscriber (not ephemeral: it exists only because the operator chose to keep \
         transcripts, it is never emitted by default, and it requires its own Emit grant)",
    )
}

/// Descriptor for `voice.intent@1`: non-retained, **ephemeral**, `SafetyClass::Standard`.
pub fn voice_intent_schema() -> Schema {
    Schema::new(
        voice_intent(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": [
                "wake_id",
                "satellite_path",
                "route",
                "speaker",
                "match_micros",
                "total_micros",
                "decided_at"
            ],
            "properties": {
                "wake_id": { "type": "string", "format": "uuid" },
                "satellite_path": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_SATELLITE_PATH_LEN
                },
                "route": {
                    "type": "string",
                    "enum": [
                        "local_fast",
                        "agent_fallback",
                        "no_match",
                        "blocked",
                        "ask_required",
                        "completed",
                        "answered",
                        "denied",
                        "unknown",
                        "failed"
                    ]
                },
                "action": {
                    "oneOf": [intent_action_json(), { "type": "null" }]
                },
                "target_path": { "type": ["string", "null"], "maxLength": MAX_SATELLITE_PATH_LEN },
                "reason": { "type": ["string", "null"], "maxLength": MAX_LABEL_LEN },
                "reply_text": { "type": ["string", "null"], "maxLength": MAX_REPLY_CHARS },
                "speaker": speaker_claim_json(),
                "match_micros": { "type": "integer", "minimum": 0 },
                "total_micros": { "type": "integer", "minimum": 0 },
                "decided_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    // Invariant 11: the decision reveals what was asked and about which thing, so it is
    // live-only like the transcript it was derived from.
    .with_ephemeral(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Intent decision for one wake: route, optional action, optional target path and timing \
         (ephemeral: it reveals what was asked and about which thing, and it carries no \
         transcript text, so it is live-only and never reaches a storage or agent subscriber)",
    )
}

/// Descriptor for `voice.reply@1`: non-retained, **ephemeral**, `SafetyClass::Standard`.
pub fn voice_reply_schema() -> Schema {
    Schema::new(
        voice_reply(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["wake_id", "satellite_path", "text", "spoken_at"],
            "properties": {
                "wake_id": { "type": "string", "format": "uuid" },
                "satellite_path": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_SATELLITE_PATH_LEN
                },
                "text": { "type": "string", "minLength": 1, "maxLength": MAX_REPLY_CHARS },
                "audio": {
                    "oneOf": [audio_handle_json(), { "type": "null" }]
                },
                "voice": { "type": ["string", "null"], "maxLength": MAX_LABEL_LEN },
                "spoken_at": { "type": "string", "format": "date-time" }
            }
        }),
    )
    .with_retained(false)
    // Invariant 11: a spoken reply is the other half of the same private conversation.
    .with_ephemeral(true)
    .with_safety(SafetyClass::Standard)
    .with_description(
        "Text (and optional synthesised audio handle) to speak back on the waking satellite \
         (ephemeral: a reply is the other half of a private conversation, so it is live-only and \
         never reaches a storage or agent subscriber)",
    )
}

/// Returns all five voice schema descriptors in a stable order.
///
/// No adapter in this crate registers this whole set: each registers only the schemas it emits
/// or parses, and `voice.transcript.retained@1` is registered by the speech-to-text adapter
/// alone, and only when retention is opted in. This helper exists for a caller (a test, a tool,
/// a bootstrapper) that wants every descriptor at once.
pub fn voice_schemas() -> Vec<Schema> {
    vec![
        voice_wake_schema(),
        voice_transcript_schema(),
        voice_transcript_retained_schema(),
        voice_intent_schema(),
        voice_reply_schema(),
    ]
}

/// Returns `true` if `value` is a room slug: 1..=[`MAX_ROOM_LEN`] characters of `[a-z0-9_-]`.
///
/// Rooms are path-segment shaped on purpose (Invariant 12): a display name such as "Küche" is
/// data and never becomes a segment.
pub fn is_valid_room(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_ROOM_LEN {
        return false;
    }
    value
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

/// Returns `true` if `value` is a principal path: a leading `/` followed by 1..=16 non-empty
/// segments of `[a-z0-9_-]`, no trailing slash, at most [`MAX_PRINCIPAL_LEN`] characters.
pub fn is_valid_principal_path(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_PRINCIPAL_LEN {
        return false;
    }
    let Some(rest) = value.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() || rest.ends_with('/') {
        return false;
    }
    let mut segments = 0usize;
    for segment in rest.split('/') {
        if segment.is_empty() {
            return false;
        }
        if !segment
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
        {
            return false;
        }
        segments = segments.saturating_add(1);
        if segments > MAX_PRINCIPAL_SEGMENTS {
            return false;
        }
    }
    segments >= 1
}

/// Returns `true` if `value` is a short human label: 1..=[`MAX_LABEL_LEN`] ASCII characters
/// from `[A-Za-z0-9 ._-]`, at least one alphanumeric, and no control character.
pub fn is_valid_label(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_LABEL_LEN {
        return false;
    }
    if value.chars().any(char::is_control) {
        return false;
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-'))
    {
        return false;
    }
    value.chars().any(|c| c.is_ascii_alphanumeric())
}

/// Normalises untrusted text: trims it, collapses every run of whitespace to one space, and
/// **rejects** rather than strips anything unsafe.
///
/// Rejected with [`VoiceError::InvalidPayload`]: input over [`MAX_TRANSCRIPT_BYTES`] bytes
/// (checked first, so the work below is bounded), any control character (including tab, line
/// feed and carriage return — a caller that wants to accept line breaks must normalise them
/// itself), an empty result, and a result over `max_chars` characters. Nothing is silently
/// truncated.
pub fn sanitize_text(raw: &str, max_chars: usize) -> VoiceResult<String> {
    if raw.len() > MAX_TRANSCRIPT_BYTES {
        return Err(VoiceError::InvalidPayload(format!(
            "text is {} bytes, over the {MAX_TRANSCRIPT_BYTES}-byte cap",
            raw.len()
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(VoiceError::InvalidPayload(
            "text contains a control character".to_string(),
        ));
    }
    let mut out = String::with_capacity(raw.len());
    let mut pending_space = false;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(ch);
    }
    if out.is_empty() {
        return Err(VoiceError::InvalidPayload(
            "text is empty after trimming".to_string(),
        ));
    }
    let chars = out.chars().count();
    if chars > max_chars {
        return Err(VoiceError::InvalidPayload(format!(
            "text is {chars} characters, over the {max_chars}-character cap"
        )));
    }
    Ok(out)
}

/// Handle to an audio clip held out of band by the satellite's bounded clip store.
///
/// Invariant 10: the event carries an id, never a URL or a usable token, so a stored event is
/// not a key to the audio.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioStreamHandle {
    /// Identifier a granted principal redeems for the bytes.
    pub handle_id: Uuid,
    /// Encoding of the clip, for example `pcm_s16le`; 1..=[`MAX_AUDIO_KIND_LEN`] chars of
    /// `[a-z0-9_]`.
    pub kind: String,
    /// Sample rate in hertz, within [`MIN_SAMPLE_RATE_HZ`]..=[`MAX_SAMPLE_RATE_HZ`].
    pub sample_rate_hz: u32,
    /// Channel count, 1..=[`MAX_CHANNELS`].
    pub channels: u8,
    /// Instant after which the clip is dropped and the handle stops resolving.
    pub expires_at: DateTime<Utc>,
}

impl AudioStreamHandle {
    /// Validates the encoding kind, sample rate and channel count.
    pub fn validate(&self) -> VoiceResult<()> {
        if self.kind.is_empty()
            || self.kind.len() > MAX_AUDIO_KIND_LEN
            || !self
                .kind
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(VoiceError::InvalidPayload(
                "audio kind must be 1..=32 characters of [a-z0-9_]".to_string(),
            ));
        }
        if !(MIN_SAMPLE_RATE_HZ..=MAX_SAMPLE_RATE_HZ).contains(&self.sample_rate_hz) {
            return Err(VoiceError::InvalidPayload(format!(
                "audio sample rate must be within {MIN_SAMPLE_RATE_HZ}..={MAX_SAMPLE_RATE_HZ} Hz"
            )));
        }
        if !(1..=MAX_CHANNELS).contains(&self.channels) {
            return Err(VoiceError::InvalidPayload(format!(
                "audio channels must be within 1..={MAX_CHANNELS}"
            )));
        }
        Ok(())
    }
}

/// How far the pipeline trusts that the speaker is who they claim to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeakerTrust {
    /// The speaker was authenticated (a voice-print match or a signed session).
    Verified,
    /// The speaker is unrecognised: a guest, a child, a recording, or an LLM proposal.
    Unverified,
}

/// What a stage believes about who is speaking.
///
/// An unrecognised voice is not an authenticated person (Invariant 9), so the default is
/// [`SpeakerTrust::Unverified`] and a claim is only ever narrowed, never widened, as it travels
/// down the pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeakerClaim {
    /// Principal the speaker claims to be, if any; must satisfy [`is_valid_principal_path`].
    #[serde(default)]
    pub claimed_principal: Option<String>,
    /// Trust level of the claim.
    pub trust: SpeakerTrust,
    /// Optional confidence in `0.0..=1.0`; must be finite.
    #[serde(default)]
    pub confidence: Option<f64>,
}

impl SpeakerClaim {
    /// Returns an anonymous, unverified claim: the safe default for any new wake.
    pub fn unverified() -> Self {
        Self {
            claimed_principal: None,
            trust: SpeakerTrust::Unverified,
            confidence: None,
        }
    }

    /// Returns a verified claim for `principal`, or an error if `principal` is not a valid
    /// principal path.
    pub fn verified(principal: impl Into<String>) -> VoiceResult<Self> {
        let claim = Self {
            claimed_principal: Some(principal.into()),
            trust: SpeakerTrust::Verified,
            confidence: None,
        };
        claim.validate()?;
        Ok(claim)
    }

    /// Returns `true` if this claim is [`SpeakerTrust::Verified`].
    pub fn is_verified(&self) -> bool {
        self.trust == SpeakerTrust::Verified
    }

    /// Combines two claims into the stricter one, so trust can only be lost along the pipeline.
    ///
    /// `Unverified` always wins. A principal survives only when both claims name the same one;
    /// two different claimed principals are a contradiction and yield an unverified claim with
    /// no principal. The result is `Verified` only when both claims are verified *and* agree on
    /// a principal, so it can never be a verified anonymous claim. The confidence is the minimum
    /// of the two confidences that are present; a claim with no confidence contributes nothing.
    pub fn stricter(&self, other: &SpeakerClaim) -> SpeakerClaim {
        let both_verified = self.is_verified() && other.is_verified();
        let shared_principal = match (&self.claimed_principal, &other.claimed_principal) {
            (Some(mine), Some(theirs)) if mine == theirs => Some(mine.clone()),
            _ => None,
        };
        let trust = if both_verified && shared_principal.is_some() {
            SpeakerTrust::Verified
        } else {
            SpeakerTrust::Unverified
        };
        let confidence = match (self.confidence, other.confidence) {
            (Some(mine), Some(theirs)) => Some(mine.min(theirs)),
            (Some(mine), None) => Some(mine),
            (None, Some(theirs)) => Some(theirs),
            (None, None) => None,
        };
        SpeakerClaim {
            claimed_principal: shared_principal,
            trust,
            confidence,
        }
    }

    /// Validates the claimed principal path, the confidence range, and that a verified claim
    /// actually names a principal (a verified anonymous speaker is a contradiction).
    pub fn validate(&self) -> VoiceResult<()> {
        match &self.claimed_principal {
            Some(principal) => {
                if !is_valid_principal_path(principal) {
                    return Err(VoiceError::InvalidPayload(
                        "speaker claimed_principal is not a valid principal path".to_string(),
                    ));
                }
            }
            None => {
                if self.trust == SpeakerTrust::Verified {
                    return Err(VoiceError::InvalidPayload(
                        "a verified speaker claim must name a principal".to_string(),
                    ));
                }
            }
        }
        if let Some(confidence) = self.confidence {
            if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
                return Err(VoiceError::InvalidPayload(
                    "speaker confidence must be a finite number within 0.0..=1.0".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Payload for `voice.wake@1`: one wake-word detection on one satellite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceWake {
    /// Identifier correlating every later stage of this utterance.
    pub wake_id: Uuid,
    /// Room slug the satellite is in; must satisfy [`is_valid_room`].
    pub room: String,
    /// Wake word that fired; a valid label of at most [`MAX_WAKE_WORD_LEN`] characters.
    pub wake_word: String,
    /// Out-of-band handle to the captured audio.
    pub audio: AudioStreamHandle,
    /// What the satellite believes about who is speaking.
    pub speaker: SpeakerClaim,
    /// When the wake word was detected (the source's own time, never used to order the bus).
    pub detected_at: DateTime<Utc>,
}

impl VoiceWake {
    /// Validates the room, the wake word, the audio handle and the speaker claim.
    pub fn validate(&self) -> VoiceResult<()> {
        if !is_valid_room(&self.room) {
            return Err(VoiceError::InvalidPayload(
                "room must be 1..=64 characters of [a-z0-9_-]".to_string(),
            ));
        }
        if !is_valid_label(&self.wake_word) || self.wake_word.len() > MAX_WAKE_WORD_LEN {
            return Err(VoiceError::InvalidPayload(
                "wake_word must be a valid label of at most 64 characters".to_string(),
            ));
        }
        self.audio.validate()?;
        self.speaker.validate()
    }
}

impl TypedSchema for VoiceWake {
    fn schema_name() -> SchemaName {
        voice_wake()
    }

    fn schema_descriptor() -> Schema {
        voice_wake_schema()
    }
}

/// Payload for `voice.transcript@1`: the speech-to-text result for one wake.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceTranscript {
    /// Wake this transcript belongs to.
    pub wake_id: Uuid,
    /// Path of the satellite whose wake produced this transcript; must parse as a [`Path`] and be
    /// at most [`MAX_SATELLITE_PATH_LEN`] characters.
    ///
    /// Every stage emits its own `Fact`s on a Thing **it owns** (Invariant 1, the owner-fact
    /// rule), so a transcript no longer travels on the satellite's own path and the waking
    /// satellite is carried here as data instead of being inferred from the event's path.
    pub satellite_path: String,
    /// Recognised text: non-empty, at most [`MAX_TRANSCRIPT_CHARS`] characters and
    /// [`MAX_TRANSCRIPT_BYTES`] bytes, and free of control characters.
    pub text: String,
    /// Optional recogniser confidence in `0.0..=1.0`; must be finite.
    #[serde(default)]
    pub confidence: Option<f64>,
    /// Optional language tag, 1..=[`MAX_LANGUAGE_LEN`] characters of `[a-zA-Z_-]`.
    #[serde(default)]
    pub language: Option<String>,
    /// What this stage believes about who is speaking.
    pub speaker: SpeakerClaim,
    /// Audio clip the text was recognised from.
    pub audio_handle_id: Uuid,
    /// When the transcript was produced (the source's own time).
    pub transcribed_at: DateTime<Utc>,
}

impl VoiceTranscript {
    /// Validates the satellite path, the text, the confidence, the language tag and the speaker
    /// claim.
    pub fn validate(&self) -> VoiceResult<()> {
        validate_satellite_path(self.satellite_path.as_str())?;
        if self.text.is_empty() {
            return Err(VoiceError::InvalidPayload(
                "transcript text must not be empty".to_string(),
            ));
        }
        if self.text.len() > MAX_TRANSCRIPT_BYTES {
            return Err(VoiceError::InvalidPayload(format!(
                "transcript text must be at most {MAX_TRANSCRIPT_BYTES} bytes"
            )));
        }
        if self.text.chars().count() > MAX_TRANSCRIPT_CHARS {
            return Err(VoiceError::InvalidPayload(format!(
                "transcript text must be at most {MAX_TRANSCRIPT_CHARS} characters"
            )));
        }
        if self.text.chars().any(char::is_control) {
            return Err(VoiceError::InvalidPayload(
                "transcript text must not contain control characters".to_string(),
            ));
        }
        if let Some(confidence) = self.confidence {
            if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
                return Err(VoiceError::InvalidPayload(
                    "transcript confidence must be a finite number within 0.0..=1.0".to_string(),
                ));
            }
        }
        if let Some(language) = &self.language {
            if language.is_empty()
                || language.len() > MAX_LANGUAGE_LEN
                || !language
                    .chars()
                    .all(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '-'))
            {
                return Err(VoiceError::InvalidPayload(
                    "transcript language must be 1..=16 characters of [a-zA-Z_-]".to_string(),
                ));
            }
        }
        self.speaker.validate()
    }
}

impl TypedSchema for VoiceTranscript {
    fn schema_name() -> SchemaName {
        voice_transcript()
    }

    fn schema_descriptor() -> Schema {
        voice_transcript_schema()
    }
}

/// Payload for `voice.transcript.retained@1`: the explicit opt-in copy of a transcript.
///
/// Emitted only when the operator asks for transcript retention, and only under its own grant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedVoiceTranscript {
    /// The transcript the operator chose to keep.
    pub transcript: VoiceTranscript,
}

impl RetainedVoiceTranscript {
    /// Delegates to [`VoiceTranscript::validate`].
    pub fn validate(&self) -> VoiceResult<()> {
        self.transcript.validate()
    }
}

impl TypedSchema for RetainedVoiceTranscript {
    fn schema_name() -> SchemaName {
        voice_transcript_retained()
    }

    fn schema_descriptor() -> Schema {
        voice_transcript_retained_schema()
    }
}

/// How an intent was decided, or why it was not acted on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentRoute {
    /// The offline matcher resolved the utterance with no model in the loop.
    LocalFast,
    /// The utterance was handed to a guarded agent fallback.
    AgentFallback,
    /// Nothing matched and no fallback was configured.
    NoMatch,
    /// The voice guard blocked the actuation outright.
    Blocked,
    /// The request was submitted only after this adapter proved the bus decision would be
    /// `Ask`, so the request suspends until a human principal other than the requester
    /// approves it (Invariant 8).
    AskRequired,
    /// The target's owner answered and the answer reports the outcome.
    Completed,
    /// The agent fallback answered with words only: nothing was requested.
    Answered,
    /// The bus or a human approver denied the request.
    Denied,
    /// The outcome is **unknown**: the request timed out, found no route, was rate limited, or
    /// the owner's answer does not report whether the action happened (Invariant 6).
    Unknown,
    /// The actuation failed: a handler error, a transport failure or a malformed answer.
    Failed,
}

/// Direction of a cover (blind, curtain, garage door) command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverCommand {
    /// Move towards fully open.
    Open,
    /// Move towards fully closed.
    Close,
    /// Stop where it is.
    Stop,
}

/// A physical-safety verb, used to describe what an actuation would do to a critical target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActuateVerb {
    /// Engage a lock.
    Lock,
    /// Release a lock.
    Unlock,
    /// Open a barrier.
    Open,
    /// Close a barrier.
    Close,
}

/// The thing-agnostic action an utterance asks for.
///
/// A light, a socket or a fan is the same `Switch`; a dimmer is `Brightness`; a blind or a
/// garage door is `Cover`; a door lock is `Lock`; anything else is a `Query`. No device word
/// reaches `totem-core` (RULES.md rule 9).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IntentAction {
    /// Turn something on or off.
    Switch {
        /// `true` to turn on, `false` to turn off.
        on: bool,
    },
    /// Set a normalised brightness level.
    Brightness {
        /// Level in `0.0..=1.0`; must be finite.
        level: f64,
    },
    /// Move a cover.
    Cover {
        /// Direction of travel.
        command: CoverCommand,
    },
    /// Engage or release a lock.
    Lock {
        /// `true` to lock, `false` to unlock.
        locked: bool,
    },
    /// Ask a question instead of actuating.
    Query {
        /// Question slug, 1..=[`MAX_QUESTION_LEN`] characters of `[a-z_]`.
        question: String,
    },
}

impl IntentAction {
    /// Validates the numeric and free-text variants; the closed variants are always valid.
    pub fn validate(&self) -> VoiceResult<()> {
        match self {
            Self::Switch { .. } | Self::Cover { .. } | Self::Lock { .. } => Ok(()),
            Self::Brightness { level } => {
                if !level.is_finite() || !(0.0..=1.0).contains(level) {
                    return Err(VoiceError::InvalidPayload(
                        "brightness level must be a finite number within 0.0..=1.0".to_string(),
                    ));
                }
                Ok(())
            }
            Self::Query { question } => {
                if question.is_empty()
                    || question.len() > MAX_QUESTION_LEN
                    || !question
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c == '_')
                {
                    return Err(VoiceError::InvalidPayload(
                        "query question must be 1..=64 characters of [a-z_]".to_string(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Payload for `voice.intent@1`: what the pipeline decided to do about one wake.
///
/// The transcript text is deliberately absent: only the decision, the target and the timing
/// travel, so a recorded decision cannot be read back into a conversation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceIntent {
    /// Wake this decision belongs to.
    pub wake_id: Uuid,
    /// Path of the satellite that should be told the outcome; must parse as a [`Path`] and be at
    /// most [`MAX_SATELLITE_PATH_LEN`] characters.
    ///
    /// This adapter emits `voice.intent@1` on a Thing **it owns** (Invariant 1, the owner-fact
    /// rule), so the waking satellite travels as data and the text-to-speech stage reads it from
    /// here rather than from the intent event's path.
    pub satellite_path: String,
    /// How the decision was reached, or why nothing was actuated.
    pub route: IntentRoute,
    /// The action to perform, when there is one.
    #[serde(default)]
    pub action: Option<IntentAction>,
    /// Target thing path, when there is one; must parse as a [`Path`].
    #[serde(default)]
    pub target_path: Option<String>,
    /// Short machine-readable reason, at most [`MAX_LABEL_LEN`] characters, no control
    /// characters.
    #[serde(default)]
    pub reason: Option<String>,
    /// Text to speak back, at most [`MAX_REPLY_CHARS`] characters, no control characters.
    #[serde(default)]
    pub reply_text: Option<String>,
    /// What the pipeline believes about who is speaking.
    pub speaker: SpeakerClaim,
    /// Microseconds spent in the offline matcher.
    pub match_micros: u64,
    /// Microseconds spent in the whole decision, including any fallback.
    pub total_micros: u64,
    /// When the decision was made.
    pub decided_at: DateTime<Utc>,
}

impl VoiceIntent {
    /// Validates the satellite path, the action, the target path, the reason, the reply text and
    /// the speaker claim.
    ///
    /// The action is validated too, so an intent carrying an action the action schema would reject
    /// — for example an LLM-supplied `Query` question that is not 1..=64 characters of `[a-z_]` —
    /// never reaches the bus.
    pub fn validate(&self) -> VoiceResult<()> {
        validate_satellite_path(self.satellite_path.as_str())?;
        if let Some(action) = &self.action {
            action.validate()?;
        }
        if let Some(target_path) = &self.target_path {
            Path::new(target_path).map_err(|err| {
                VoiceError::InvalidPayload(format!("target_path is not a valid path: {err}"))
            })?;
        }
        if let Some(reason) = &self.reason {
            if reason.chars().count() > MAX_LABEL_LEN || reason.chars().any(char::is_control) {
                return Err(VoiceError::InvalidPayload(
                    "reason must be at most 64 characters with no control characters".to_string(),
                ));
            }
        }
        if let Some(reply_text) = &self.reply_text {
            if reply_text.chars().count() > MAX_REPLY_CHARS
                || reply_text.chars().any(char::is_control)
            {
                return Err(VoiceError::InvalidPayload(
                    "reply_text must be at most 1000 characters with no control characters"
                        .to_string(),
                ));
            }
        }
        self.speaker.validate()
    }
}

impl TypedSchema for VoiceIntent {
    fn schema_name() -> SchemaName {
        voice_intent()
    }

    fn schema_descriptor() -> Schema {
        voice_intent_schema()
    }
}

/// Request payload for one voice actuation, sent under the target's own request schema.
///
/// It carries only what the target needs to act — the [`IntentAction`] and the `wake_id` that
/// correlates the request with the `ephemeral` `voice.intent@1` decision — plus nothing else.
/// The speaker claim, the route and the reason stay in that ephemeral intent event. The link
/// between the two is **not** `caused_by`: a request is derived from the transcript event, so its
/// `caused_by` points at the transcript, and [`VoiceIntent`] carries no correlation id. The join
/// keys are the `wake_id` both carry and the `trace_id` the bus copies along the causal chain.
///
/// A target adapter that wants voice control must accept this shape under its own request
/// schema. `totem-core` does not validate a payload against a schema's `json_schema`, so
/// nothing enforces that a target's declared shape matches this one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VoiceActuation {
    /// Wake this actuation belongs to.
    pub wake_id: Uuid,
    /// The action that was requested.
    pub action: IntentAction,
}

impl VoiceActuation {
    /// Validates the action. The payload carries no speaker claim and no utterance digest.
    pub fn validate(&self) -> VoiceResult<()> {
        self.action.validate()
    }
}

/// Payload for `voice.reply@1`: what to speak back on the waking satellite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VoiceReply {
    /// Wake this reply answers.
    pub wake_id: Uuid,
    /// Path of the satellite that should speak; must parse as a [`Path`] and be at most
    /// [`MAX_SATELLITE_PATH_LEN`] characters.
    pub satellite_path: String,
    /// Text to speak: non-empty, at most [`MAX_REPLY_CHARS`] characters, no control characters.
    pub text: String,
    /// Optional handle to the synthesised audio.
    #[serde(default)]
    pub audio: Option<AudioStreamHandle>,
    /// Optional voice name; a valid label.
    #[serde(default)]
    pub voice: Option<String>,
    /// When the reply was produced.
    pub spoken_at: DateTime<Utc>,
}

impl VoiceReply {
    /// Validates the satellite path, the text, the optional audio handle and the optional voice.
    pub fn validate(&self) -> VoiceResult<()> {
        validate_satellite_path(self.satellite_path.as_str())?;
        if self.text.is_empty() {
            return Err(VoiceError::InvalidPayload(
                "reply text must not be empty".to_string(),
            ));
        }
        if self.text.chars().count() > MAX_REPLY_CHARS {
            return Err(VoiceError::InvalidPayload(format!(
                "reply text must be at most {MAX_REPLY_CHARS} characters"
            )));
        }
        if self.text.chars().any(char::is_control) {
            return Err(VoiceError::InvalidPayload(
                "reply text must not contain control characters".to_string(),
            ));
        }
        if let Some(audio) = &self.audio {
            audio.validate()?;
        }
        if let Some(voice) = &self.voice {
            if !is_valid_label(voice) {
                return Err(VoiceError::InvalidPayload(
                    "voice must be a valid label".to_string(),
                ));
            }
        }
        Ok(())
    }
}

impl TypedSchema for VoiceReply {
    fn schema_name() -> SchemaName {
        voice_reply()
    }

    fn schema_descriptor() -> Schema {
        voice_reply_schema()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handle() -> AudioStreamHandle {
        AudioStreamHandle {
            handle_id: Uuid::nil(),
            kind: "pcm_s16le".to_string(),
            sample_rate_hz: 16_000,
            channels: 1,
            expires_at: Utc::now(),
        }
    }

    fn transcript() -> VoiceTranscript {
        VoiceTranscript {
            wake_id: Uuid::nil(),
            satellite_path: "/home/rooms/kitchen/voice_satellite".to_string(),
            text: "turn off the kitchen lights".to_string(),
            confidence: Some(0.91),
            language: Some("en".to_string()),
            speaker: SpeakerClaim::unverified(),
            audio_handle_id: Uuid::nil(),
            transcribed_at: Utc::now(),
        }
    }

    fn intent() -> VoiceIntent {
        VoiceIntent {
            wake_id: Uuid::nil(),
            satellite_path: "/home/rooms/kitchen/voice_satellite".to_string(),
            route: IntentRoute::LocalFast,
            action: Some(IntentAction::Switch { on: false }),
            target_path: Some("/home/rooms/kitchen/lights".to_string()),
            reason: Some("matched_grammar".to_string()),
            reply_text: Some("kitchen lights off".to_string()),
            speaker: SpeakerClaim::unverified(),
            match_micros: 12,
            total_micros: 40,
            decided_at: Utc::now(),
        }
    }

    fn reply() -> VoiceReply {
        VoiceReply {
            wake_id: Uuid::nil(),
            satellite_path: "/home/rooms/kitchen/voice_satellite".to_string(),
            text: "kitchen lights off".to_string(),
            audio: Some(handle()),
            voice: Some("voice_1".to_string()),
            spoken_at: Utc::now(),
        }
    }

    #[test]
    fn schema_names_are_exact() {
        assert_eq!(voice_wake().as_str(), VOICE_WAKE_SCHEMA);
        assert_eq!(voice_transcript().as_str(), VOICE_TRANSCRIPT_SCHEMA);
        assert_eq!(
            voice_transcript_retained().as_str(),
            VOICE_TRANSCRIPT_RETAINED_SCHEMA
        );
        assert_eq!(voice_intent().as_str(), VOICE_INTENT_SCHEMA);
        assert_eq!(voice_reply().as_str(), VOICE_REPLY_SCHEMA);
    }

    #[test]
    fn every_schema_is_non_retained_standard_and_only_the_opt_in_is_not_ephemeral() {
        let schemas = voice_schemas();
        assert_eq!(schemas.len(), 5);
        for schema in &schemas {
            assert!(!schema.retained, "{} must not be retained", schema.name);
            assert_eq!(schema.safety, SafetyClass::Standard);
            assert!(!schema.description.is_empty());
            assert_eq!(schema.json_schema["type"], "object");
        }
        let ephemeral = |name: &str| {
            schemas
                .iter()
                .find(|s| s.name.as_str() == name)
                .map(|s| s.ephemeral)
        };
        assert_eq!(ephemeral(VOICE_WAKE_SCHEMA), Some(true));
        assert_eq!(ephemeral(VOICE_TRANSCRIPT_SCHEMA), Some(true));
        assert_eq!(ephemeral(VOICE_INTENT_SCHEMA), Some(true));
        assert_eq!(ephemeral(VOICE_REPLY_SCHEMA), Some(true));
        assert_eq!(ephemeral(VOICE_TRANSCRIPT_RETAINED_SCHEMA), Some(false));
    }

    #[test]
    fn room_allowlist() {
        assert!(is_valid_room("kitchen"));
        assert!(is_valid_room("camera_1"));
        assert!(is_valid_room("bedroom-2"));
        assert!(!is_valid_room(""));
        assert!(!is_valid_room("Kitchen"));
        assert!(!is_valid_room("kitchen "));
        assert!(!is_valid_room("kitchen\n"));
        assert!(!is_valid_room("kitchen/lights"));
        assert!(!is_valid_room(&"a".repeat(MAX_ROOM_LEN + 1)));
        assert!(is_valid_room(&"a".repeat(MAX_ROOM_LEN)));
    }

    #[test]
    fn principal_path_allowlist() {
        assert!(is_valid_principal_path("/principals/root"));
        assert!(is_valid_principal_path("/adapters/voice_1"));
        assert!(!is_valid_principal_path("principals/root"));
        assert!(!is_valid_principal_path("/"));
        assert!(!is_valid_principal_path("/principals/"));
        assert!(!is_valid_principal_path("/principals//root"));
        assert!(!is_valid_principal_path("/Principals/root"));
        assert!(!is_valid_principal_path("/principals/root "));
        assert!(!is_valid_principal_path("/principals/ro.ot"));
        let deep = format!("/{}", vec!["a"; MAX_PRINCIPAL_SEGMENTS + 1].join("/"));
        assert!(!is_valid_principal_path(&deep));
        let at_limit = format!("/{}", vec!["a"; MAX_PRINCIPAL_SEGMENTS].join("/"));
        assert!(is_valid_principal_path(&at_limit));
        assert!(!is_valid_principal_path(&format!(
            "/{}",
            "a".repeat(MAX_PRINCIPAL_LEN)
        )));
    }

    #[test]
    fn label_allowlist() {
        assert!(is_valid_label("Hey Totem"));
        assert!(is_valid_label("voice_1"));
        assert!(is_valid_label("kitchen-light.2"));
        assert!(!is_valid_label(""));
        assert!(!is_valid_label("   "));
        assert!(!is_valid_label("kitchen\nlight"));
        assert!(!is_valid_label("kitchen\u{7f}light"));
        assert!(!is_valid_label("küche"));
        assert!(!is_valid_label(&"a".repeat(MAX_LABEL_LEN + 1)));
    }

    #[test]
    fn sanitize_text_trims_and_collapses() {
        assert_eq!(
            sanitize_text("  turn   off \u{a0} the kitchen lights  ", MAX_UTTERANCE_CHARS)
                .expect("valid text"),
            "turn off the kitchen lights"
        );
    }

    #[test]
    fn sanitize_text_rejects_control_characters() {
        for raw in ["a\u{0}b", "a\u{1b}[31m", "a\u{7f}b", "a\u{9f}b", "line\nbreak"] {
            assert!(
                matches!(
                    sanitize_text(raw, MAX_TRANSCRIPT_CHARS),
                    Err(VoiceError::InvalidPayload(_))
                ),
                "{raw:?} must be rejected"
            );
        }
    }

    #[test]
    fn sanitize_text_rejects_empty_over_long_and_over_bytes() {
        assert!(sanitize_text("   ", MAX_UTTERANCE_CHARS).is_err());
        assert!(sanitize_text("", MAX_UTTERANCE_CHARS).is_err());
        assert!(sanitize_text("abcdef", 5).is_err());
        assert_eq!(sanitize_text("abcdef", 6).expect("at cap"), "abcdef");
        let huge = "a".repeat(MAX_TRANSCRIPT_BYTES + 1);
        assert!(sanitize_text(&huge, MAX_TRANSCRIPT_CHARS).is_err());
    }

    #[test]
    fn stricter_truth_table() {
        let verified_a = SpeakerClaim::verified("/principals/a").expect("valid principal");
        let verified_b = SpeakerClaim::verified("/principals/b").expect("valid principal");
        let anon = SpeakerClaim::unverified();

        // Verified + verified, same principal: stays verified.
        let same = verified_a.stricter(&verified_a);
        assert!(same.is_verified());
        assert_eq!(same.claimed_principal.as_deref(), Some("/principals/a"));

        // Verified + verified, different principals: contradiction, unverified and anonymous.
        let conflict = verified_a.stricter(&verified_b);
        assert!(!conflict.is_verified());
        assert_eq!(conflict.claimed_principal, None);
        assert!(conflict.validate().is_ok());

        // Unverified always wins.
        let mixed = verified_a.stricter(&anon);
        assert!(!mixed.is_verified());
        assert_eq!(mixed.claimed_principal, None);

        // Anonymous + anonymous stays anonymous.
        let both_anon = anon.stricter(&anon);
        assert!(!both_anon.is_verified());
        assert_eq!(both_anon.claimed_principal, None);

        // Confidences combine by minimum; a missing confidence contributes nothing.
        let mut low = verified_a.clone();
        low.confidence = Some(0.2);
        let mut high = verified_a.clone();
        high.confidence = Some(0.8);
        assert_eq!(verified_a.stricter(&low).confidence, Some(0.2));
        assert_eq!(high.stricter(&low).confidence, Some(0.2));
        assert_eq!(anon.stricter(&high).confidence, Some(0.8));
        assert_eq!(anon.stricter(&anon).confidence, None);
    }

    #[test]
    fn audio_handle_validation() {
        let mut audio = handle();
        assert!(audio.validate().is_ok());

        audio.kind = String::new();
        assert!(audio.validate().is_err());
        audio.kind = "PCM S16LE".to_string();
        assert!(audio.validate().is_err());
        audio.kind = "a".repeat(MAX_AUDIO_KIND_LEN + 1);
        assert!(audio.validate().is_err());
        audio.kind = "pcm_s16le".to_string();

        audio.sample_rate_hz = MIN_SAMPLE_RATE_HZ - 1;
        assert!(audio.validate().is_err());
        audio.sample_rate_hz = MAX_SAMPLE_RATE_HZ + 1;
        assert!(audio.validate().is_err());
        audio.sample_rate_hz = MIN_SAMPLE_RATE_HZ;
        assert!(audio.validate().is_ok());
        audio.sample_rate_hz = MAX_SAMPLE_RATE_HZ;
        assert!(audio.validate().is_ok());

        audio.channels = 0;
        assert!(audio.validate().is_err());
        audio.channels = MAX_CHANNELS + 1;
        assert!(audio.validate().is_err());
        audio.channels = MAX_CHANNELS;
        assert!(audio.validate().is_ok());
    }

    #[test]
    fn speaker_claim_validation() {
        assert!(SpeakerClaim::unverified().validate().is_ok());
        assert!(SpeakerClaim::verified("/principals/root").is_ok());
        assert!(SpeakerClaim::verified("principals/root").is_err());

        let anonymous_verified = SpeakerClaim {
            claimed_principal: None,
            trust: SpeakerTrust::Verified,
            confidence: None,
        };
        assert!(anonymous_verified.validate().is_err());

        let bad_confidence = SpeakerClaim {
            claimed_principal: Some("/principals/root".to_string()),
            trust: SpeakerTrust::Verified,
            confidence: Some(1.5),
        };
        assert!(bad_confidence.validate().is_err());

        let nan_confidence = SpeakerClaim {
            confidence: Some(f64::NAN),
            ..SpeakerClaim::unverified()
        };
        assert!(nan_confidence.validate().is_err());
    }

    #[test]
    fn wake_validation() {
        let wake = VoiceWake {
            wake_id: Uuid::nil(),
            room: "kitchen".to_string(),
            wake_word: "Hey Totem".to_string(),
            audio: handle(),
            speaker: SpeakerClaim::unverified(),
            detected_at: Utc::now(),
        };
        assert!(wake.validate().is_ok());

        let mut bad_room = wake.clone();
        bad_room.room = "Kitchen".to_string();
        assert!(bad_room.validate().is_err());

        let mut bad_word = wake.clone();
        bad_word.wake_word = "  ".to_string();
        assert!(bad_word.validate().is_err());

        let mut bad_audio = wake.clone();
        bad_audio.audio.channels = 0;
        assert!(bad_audio.validate().is_err());

        let mut bad_speaker = wake;
        bad_speaker.speaker.trust = SpeakerTrust::Verified;
        assert!(bad_speaker.validate().is_err());
    }

    #[test]
    fn transcript_validation() {
        let base = transcript();
        assert!(base.validate().is_ok());

        let mut empty = base.clone();
        empty.text = String::new();
        assert!(empty.validate().is_err());

        let mut control = base.clone();
        control.text = "hello\u{0}world".to_string();
        assert!(control.validate().is_err());

        let mut too_many_chars = base.clone();
        too_many_chars.text = "a".repeat(MAX_TRANSCRIPT_CHARS + 1);
        assert!(too_many_chars.validate().is_err());

        let mut too_many_bytes = base.clone();
        too_many_bytes.text = "é".repeat(MAX_TRANSCRIPT_BYTES / 2 + 1);
        assert!(too_many_bytes.validate().is_err());

        let mut bad_confidence = base.clone();
        bad_confidence.confidence = Some(-0.1);
        assert!(bad_confidence.validate().is_err());

        let mut bad_speaker = base.clone();
        bad_speaker.speaker.claimed_principal = Some("root".to_string());
        assert!(bad_speaker.validate().is_err());

        let mut bad_language = base.clone();
        bad_language.language = Some("en/GB".to_string());
        assert!(bad_language.validate().is_err());

        let mut long_language = base.clone();
        long_language.language = Some("a".repeat(MAX_LANGUAGE_LEN + 1));
        assert!(long_language.validate().is_err());

        let mut empty_language = base;
        empty_language.language = Some(String::new());
        assert!(empty_language.validate().is_err());
    }

    #[test]
    fn retained_transcript_delegates() {
        let retained = RetainedVoiceTranscript {
            transcript: transcript(),
        };
        assert!(retained.validate().is_ok());

        let mut bad = retained;
        bad.transcript.text = String::new();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn intent_action_validation() {
        assert!(IntentAction::Switch { on: true }.validate().is_ok());
        assert!(IntentAction::Cover {
            command: CoverCommand::Stop
        }
        .validate()
        .is_ok());
        assert!(IntentAction::Lock { locked: true }.validate().is_ok());
        assert!(IntentAction::Brightness { level: 0.5 }.validate().is_ok());
        assert!(IntentAction::Brightness { level: 1.5 }.validate().is_err());
        assert!(IntentAction::Brightness { level: f64::NAN }.validate().is_err());
        assert!(IntentAction::Query {
            question: "is_garage_open".to_string()
        }
        .validate()
        .is_ok());
        assert!(IntentAction::Query {
            question: String::new()
        }
        .validate()
        .is_err());
        assert!(IntentAction::Query {
            question: "Is Garage Open".to_string()
        }
        .validate()
        .is_err());
        assert!(IntentAction::Query {
            question: "a".repeat(MAX_QUESTION_LEN + 1)
        }
        .validate()
        .is_err());
    }

    #[test]
    fn intent_validation() {
        let base = intent();
        assert!(base.validate().is_ok());

        let mut bad_path = base.clone();
        bad_path.target_path = Some("home/rooms/kitchen".to_string());
        assert!(bad_path.validate().is_err());

        let mut bad_reason = base.clone();
        bad_reason.reason = Some("a".repeat(MAX_LABEL_LEN + 1));
        assert!(bad_reason.validate().is_err());

        let mut control_reason = base.clone();
        control_reason.reason = Some("bad\u{1b}reason".to_string());
        assert!(control_reason.validate().is_err());

        let mut bad_reply = base.clone();
        bad_reply.reply_text = Some("a".repeat(MAX_REPLY_CHARS + 1));
        assert!(bad_reply.validate().is_err());

        let mut control_reply = base.clone();
        control_reply.reply_text = Some("bad\nreply".to_string());
        assert!(control_reply.validate().is_err());

        let mut bad_speaker = base;
        bad_speaker.speaker.confidence = Some(2.0);
        assert!(bad_speaker.validate().is_err());
    }

    #[test]
    fn actuation_validation_checks_only_the_action() {
        let base = VoiceActuation {
            wake_id: Uuid::nil(),
            action: IntentAction::Lock { locked: false },
        };
        assert!(base.validate().is_ok());

        let mut bad_action = base;
        bad_action.action = IntentAction::Brightness { level: 2.0 };
        assert!(bad_action.validate().is_err());
    }

    #[test]
    fn the_actuation_payload_carries_no_speaker_and_no_utterance_digest() {
        let actuation = VoiceActuation {
            wake_id: Uuid::nil(),
            action: IntentAction::Switch { on: true },
        };
        let encoded = serde_json::to_value(&actuation).expect("serialize");
        let object = encoded.as_object().expect("the payload is an object");
        assert_eq!(object.len(), 2, "only action and wake_id may travel: {encoded}");
        assert!(object.contains_key("action"));
        assert!(object.contains_key("wake_id"));
        assert!(!object.contains_key("speaker"));
        assert!(!object.contains_key("utterance_hash"));
    }

    #[test]
    fn every_route_serialises_to_its_documented_name() {
        for (route, name) in [
            (IntentRoute::LocalFast, "local_fast"),
            (IntentRoute::AgentFallback, "agent_fallback"),
            (IntentRoute::NoMatch, "no_match"),
            (IntentRoute::Blocked, "blocked"),
            (IntentRoute::AskRequired, "ask_required"),
            (IntentRoute::Completed, "completed"),
            (IntentRoute::Answered, "answered"),
            (IntentRoute::Denied, "denied"),
            (IntentRoute::Unknown, "unknown"),
            (IntentRoute::Failed, "failed"),
        ] {
            assert_eq!(
                serde_json::to_value(route).expect("serialize"),
                Value::String(name.to_string())
            );
        }
    }

    #[test]
    fn reply_validation() {
        let base = reply();
        assert!(base.validate().is_ok());

        let mut bad_path = base.clone();
        bad_path.satellite_path = "home/rooms/kitchen".to_string();
        assert!(bad_path.validate().is_err());

        let mut long_path = base.clone();
        long_path.satellite_path = format!("/{}", "a".repeat(MAX_SATELLITE_PATH_LEN));
        assert!(long_path.validate().is_err());

        let mut empty_text = base.clone();
        empty_text.text = String::new();
        assert!(empty_text.validate().is_err());

        let mut long_text = base.clone();
        long_text.text = "a".repeat(MAX_REPLY_CHARS + 1);
        assert!(long_text.validate().is_err());

        let mut control_text = base.clone();
        control_text.text = "hello\u{0}".to_string();
        assert!(control_text.validate().is_err());

        let mut bad_audio = base.clone();
        bad_audio.audio = Some(AudioStreamHandle {
            sample_rate_hz: 1,
            ..handle()
        });
        assert!(bad_audio.validate().is_err());

        let mut bad_voice = base.clone();
        bad_voice.voice = Some("  ".to_string());
        assert!(bad_voice.validate().is_err());

        let mut no_audio = base;
        no_audio.audio = None;
        no_audio.voice = None;
        assert!(no_audio.validate().is_ok());
    }

    #[test]
    fn payloads_round_trip_through_json() {
        let wake = VoiceWake {
            wake_id: Uuid::nil(),
            room: "kitchen".to_string(),
            wake_word: "Hey Totem".to_string(),
            audio: handle(),
            speaker: SpeakerClaim::verified("/principals/root").expect("valid principal"),
            detected_at: Utc::now(),
        };
        let json = serde_json::to_value(&wake).expect("serialize");
        let back: VoiceWake = serde_json::from_value(json).expect("deserialize");
        assert_eq!(wake, back);

        let transcript = transcript();
        let back: VoiceTranscript =
            serde_json::from_value(serde_json::to_value(&transcript).expect("serialize"))
                .expect("deserialize");
        assert_eq!(transcript, back);

        let retained = RetainedVoiceTranscript {
            transcript: transcript.clone(),
        };
        let back: RetainedVoiceTranscript =
            serde_json::from_value(serde_json::to_value(&retained).expect("serialize"))
                .expect("deserialize");
        assert_eq!(retained, back);

        let intent = intent();
        let back: VoiceIntent =
            serde_json::from_value(serde_json::to_value(&intent).expect("serialize"))
                .expect("deserialize");
        assert_eq!(intent, back);

        let reply = reply();
        let back: VoiceReply =
            serde_json::from_value(serde_json::to_value(&reply).expect("serialize"))
                .expect("deserialize");
        assert_eq!(reply, back);

        let actuation = VoiceActuation {
            wake_id: Uuid::nil(),
            action: IntentAction::Switch { on: true },
        };
        let back: VoiceActuation =
            serde_json::from_value(serde_json::to_value(&actuation).expect("serialize"))
                .expect("deserialize");
        assert_eq!(actuation, back);

        let audio = handle();
        let handle_json = serde_json::to_value(&audio).expect("serialize");
        let back: AudioStreamHandle = serde_json::from_value(handle_json).expect("deserialize");
        assert_eq!(audio, back);
    }

    #[test]
    fn intent_action_is_tagged_by_type() {
        let cases = [
            (IntentAction::Switch { on: true }, "switch"),
            (IntentAction::Brightness { level: 0.25 }, "brightness"),
            (
                IntentAction::Cover {
                    command: CoverCommand::Open,
                },
                "cover",
            ),
            (IntentAction::Lock { locked: false }, "lock"),
            (
                IntentAction::Query {
                    question: "is_garage_open".to_string(),
                },
                "query",
            ),
        ];
        for (action, tag) in cases {
            let value = serde_json::to_value(&action).expect("serialize");
            assert_eq!(value["type"], tag);
            let back: IntentAction = serde_json::from_value(value).expect("deserialize");
            assert_eq!(action, back);
        }
    }

    #[test]
    fn a_voice_intent_carrying_an_invalid_action_is_rejected() {
        let mut value = intent();
        assert!(value.validate().is_ok(), "the fixture intent is valid");

        // An LLM-supplied question that breaks the action allowlist must not survive validation.
        value.action = Some(IntentAction::Query {
            question: "Is The Garage Open Right Now?".to_string(),
        });
        assert!(
            value.validate().is_err(),
            "an intent carrying an action the action schema rejects must not validate"
        );

        value.action = Some(IntentAction::Query {
            question: "x".repeat(MAX_QUESTION_LEN + 1),
        });
        assert!(value.validate().is_err());

        value.action = Some(IntentAction::Brightness { level: 1.5 });
        assert!(value.validate().is_err());

        value.action = Some(IntentAction::Brightness { level: f64::NAN });
        assert!(value.validate().is_err());

        // A valid query and no action at all both validate.
        value.action = Some(IntentAction::Query {
            question: "is_garage_open".to_string(),
        });
        assert!(value.validate().is_ok());
        value.action = None;
        assert!(value.validate().is_ok());
    }

    #[test]
    fn bus_parsed_types_reject_unknown_fields() {        let mut value = serde_json::to_value(transcript()).expect("serialize");
        if let Some(object) = value.as_object_mut() {
            object.insert("surprise".to_string(), serde_json::json!(1));
        }
        assert!(serde_json::from_value::<VoiceTranscript>(value).is_err());

        let mut value = serde_json::to_value(intent()).expect("serialize");
        if let Some(object) = value.as_object_mut() {
            object.insert("surprise".to_string(), serde_json::json!(1));
        }
        assert!(serde_json::from_value::<VoiceIntent>(value).is_err());

        let wake = VoiceWake {
            wake_id: Uuid::nil(),
            room: "kitchen".to_string(),
            wake_word: "Hey Totem".to_string(),
            audio: handle(),
            speaker: SpeakerClaim::unverified(),
            detected_at: Utc::now(),
        };
        let mut value = serde_json::to_value(wake).expect("serialize");
        if let Some(object) = value.as_object_mut() {
            object.insert("surprise".to_string(), serde_json::json!(1));
        }
        assert!(serde_json::from_value::<VoiceWake>(value).is_err());

        let retained = RetainedVoiceTranscript {
            transcript: transcript(),
        };
        let mut value = serde_json::to_value(retained).expect("serialize");
        if let Some(object) = value.as_object_mut() {
            object.insert("surprise".to_string(), serde_json::json!(1));
        }
        assert!(serde_json::from_value::<RetainedVoiceTranscript>(value).is_err());
    }

    #[test]
    fn typed_schema_impls_match_the_descriptors() {
        assert_eq!(VoiceWake::schema_name(), voice_wake());
        assert_eq!(
            VoiceWake::schema_descriptor(),
            voice_wake_schema(),
            "typed descriptor must equal the registered descriptor"
        );
        assert_eq!(VoiceTranscript::schema_name(), voice_transcript());
        assert_eq!(
            RetainedVoiceTranscript::schema_name(),
            voice_transcript_retained()
        );
        assert_eq!(VoiceIntent::schema_name(), voice_intent());
        assert_eq!(VoiceReply::schema_name(), voice_reply());
    }
}
