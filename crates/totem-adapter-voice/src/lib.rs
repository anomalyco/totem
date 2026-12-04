//! `totem-adapter-voice`: a four-stage local voice assistant pipeline built from four
//! composable Adapters over the public `totem-adapter-sdk` API, with zero core changes.
//!
//! | Stage | Adapter | Emits | Notes |
//! | --- | --- | --- | --- |
//! | 1 | [`satellite`] | `voice.wake@1` | carries an ephemeral out-of-band audio handle |
//! | 2 | [`stt`] | `voice.transcript@1` | `ephemeral` by default: never reaches a Recorder |
//! | 3 | [`intent`] | `voice.intent@1` + actuation requests | sub-50 ms offline matcher, guarded agent fallback |
//! | 4 | [`tts`] | `voice.reply@1` | spoken back to the waking satellite |
//!
//! # Ownership: every stage emits on a Thing it owns
//!
//! Invariant 1 (the owner-fact rule) lets a `Fact` land only on a Thing owned by its emitter, so
//! no stage may write onto the satellite's Thing. Each transform stage therefore mounts one Thing
//! of its own — at its configured `owned_prefix` — and emits there, causally derived from the
//! event it consumed so `trace_id`, hop budget and monotonic provenance (taint) still carry. The
//! waking satellite travels as data instead of being read off the event's path:
//! [`schemas::VoiceTranscript::satellite_path`] and [`schemas::VoiceIntent::satellite_path`] name
//! it, [`schemas::VoiceReply::satellite_path`] carries it to the satellite, and the satellite only
//! records a reply addressed to itself.
//!
//! # Privacy
//!
//! Audio bytes never travel on the bus: a wake event carries an [`AudioStreamHandle`] whose
//! bytes live in a bounded in-process [`AudioClipStore`], exactly like camera frames stay out
//! of the bus (Invariant 10). `voice.wake@1`, `voice.transcript@1`, `voice.intent@1` and
//! `voice.reply@1` are all registered `ephemeral`, so `totem-core` blocks them for
//! `SubscriberClass::Storage` and `SubscriberClass::Agent` principals even when those hold a
//! `Receive /**` grant. Retaining a transcript is an explicit opt-in that uses a separate
//! non-ephemeral schema ([`schemas::voice_transcript_retained`]) and needs its own Emit grant;
//! only the speech-to-text adapter registers it, and only when the operator opts in.
//!
//! The one place a transcript can leave the ephemeral pipeline is the optional agent fallback,
//! and it is refused unless the operator sets
//! [`AgentFallbackConfig::allow_transcript_disclosure`]. Even then the disclosure is not
//! private: `totem-core` implements no `private` label, so a Recorder granted the fallback's
//! path and schema stores the utterance. That is a deliberate, documented gap (see
//! [`intent`]), not an oversight.
//!
//! # Safety
//!
//! A voice satellite is registered as [`PrincipalKind::ExternalUntrusted`], because an
//! unrecognised voice is not an authenticated person (Invariant 9), and it downgrades every
//! speaker claim it forwards to unverified. [`guard`] then refuses to actuate a
//! [`SafetyClass::Critical`](totem_adapter_sdk::totem_core::SafetyClass) target — a lock, a garage door — for an
//! unverified speaker: by default it blocks outright. Under
//! [`CriticalVoicePolicy::Ask`](guard::CriticalVoicePolicy::Ask) the intent adapter submits the
//! request **only after proving from its own grants that the bus decision will be `Ask`**, so
//! the request really does suspend until a human approves it; if that cannot be proven nothing
//! is submitted. A target whose effective class is Critical additionally needs the operator to
//! pin an `Allow` `Receive` grant for its answer to the target's immutable `ThingId`, because
//! `totem-core` otherwise answers with a synthetic denial; without that pin nothing is submitted
//! and the room is told the operator must approve this adapter's read access. An action proposed
//! by an LLM fallback is always treated as unverified and is refused outright on a Critical
//! target, so a prompt-injected transcript can never unlock a door and can never open an
//! approval prompt on a model's behalf.
//!
//! # Speed
//!
//! The common commands ("turn off kitchen lights", "set bedroom to 50%", "is garage open?")
//! are resolved by [`matcher`], a pure deterministic grammar with no I/O, no allocation of
//! unbounded size and no model in the loop, so the decision is made in microseconds and the
//! whole local path avoids LLM latency entirely.
//!
//! # Clean room
//!
//! Nothing here is copied from another project. The HTTP contracts spoken by
//! [`stt::WhisperHttpBackend`] and [`tts::PiperHttpBackend`] are Totem's own small JSON
//! contracts for a locally hosted speech server; they are not a copy of any vendor API, and
//! compatibility with any vendor API is **not** claimed. The two names refer to the open-source
//! Whisper ([openai/whisper](https://github.com/openai/whisper)) and Piper
//! ([rhasspy/piper](https://github.com/rhasspy/piper)) projects only to say which kind of local
//! model each backend is meant to sit in front of.

#![forbid(unsafe_code)]

pub mod error;
pub mod guard;
pub mod intent;
pub mod matcher;
pub mod satellite;
pub mod schemas;
pub mod stt;
pub mod tts;

pub use error::{VoiceError, VoiceResult};
pub use guard::{
    CriticalVoicePolicy, GuardDecision, GuardInput, REPLY_ASK, REPLY_BLOCKED, REPLY_BUSY,
    REPLY_DENIED, REPLY_DONE, REPLY_FAILED, REPLY_NO_MATCH, REPLY_READ_ACCESS, REPLY_UNKNOWN,
};
pub use intent::{
    adapter_principal, AgentFallbackConfig, AgentFallbackRequest, AgentFallbackResponse,
    AgentTargetHint, IntentAdapter, IntentConfig, IntentState, IntentTarget,
    REASON_AGENT_ACTION_KIND_NOT_ALLOWED, REASON_AGENT_ACTION_NEEDS_APPROVAL,
    REASON_AGENT_ACTION_ON_CRITICAL, REASON_AGENT_ACTION_WITHOUT_TARGET,
    REASON_AGENT_TARGET_NOT_ALLOWED, REASON_AGENT_TARGET_PATH_INVALID, REASON_AGENT_UNAVAILABLE,
    REASON_BACKLOG_FULL, REASON_CRITICAL_ANSWER_GRANT_UNPINNED, REASON_CRITICAL_ASK_UNAVAILABLE,
    REASON_CRITICAL_QUERY_UNVERIFIED, REASON_REGISTRY_UNAVAILABLE, REASON_TARGET_NOT_CONFIGURED,
    MAX_INFLIGHT_TRANSCRIPTS, REGISTRY_VIEW_TTL_MS,
};
pub use matcher::{
    action_allowed_for_kind, IntentMatcher, LocalIntent, MatcherTarget, TargetKind,
};
pub use satellite::{
    AudioClip, AudioClipStore, CapturedWake, ScriptedWakeSource, VoiceSatellite,
    VoiceSatelliteConfig, VoiceSatelliteState, WakeSource, DEFAULT_MIN_WAKE_INTERVAL,
    MAX_MIN_WAKE_INTERVAL, WAKE_COOLDOWN_MARGIN,
};
pub use schemas::{
    voice_intent, voice_intent_schema, voice_reply, voice_reply_schema, voice_schemas,
    voice_transcript, voice_transcript_retained, voice_transcript_retained_schema,
    voice_transcript_schema, voice_wake, voice_wake_schema, ActuateVerb, AudioStreamHandle,
    CoverCommand, IntentAction, IntentRoute, RetainedVoiceTranscript, SpeakerClaim, SpeakerTrust,
    VoiceActuation, VoiceIntent, VoiceReply, VoiceTranscript, VoiceWake, VOICE_INTENT_SCHEMA,
    VOICE_REPLY_SCHEMA, VOICE_TRANSCRIPT_RETAINED_SCHEMA, VOICE_TRANSCRIPT_SCHEMA,
    VOICE_WAKE_SCHEMA,
};
pub use stt::{
    MockSttBackend, SttAdapter, SttBackend, SttConfig, SttState, TranscriptResult,
    WhisperHttpBackend,
};
pub use tts::{
    MockTtsBackend, PiperHttpBackend, SynthesizedSpeech, TtsAdapter, TtsBackend, TtsConfig,
    TtsState,
};
