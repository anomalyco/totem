//! Stage 3 of the voice pipeline: the fast offline intent adapter with a guarded agent fallback.
//!
//! This adapter observes `voice.transcript@1`, decides what the person asked for, and either
//! submits a request to the Thing's owner or says it could not help. It mounts exactly one Thing
//! of its own — at [`IntentConfig::owned_prefix`] — and emits `voice.intent@1` on it, plus
//! request events on target paths it was granted. Invariant 1 (the owner-fact rule) forbids a
//! `Fact` on a Thing owned by another principal, so the decision never lands on the satellite's
//! Thing: the waking satellite travels in [`VoiceIntent::satellite_path`].
//!
//! # Why the local matcher runs before any LLM
//!
//! [`crate::matcher`] is a pure deterministic grammar with no I/O and no model in the loop, so the
//! common commands ("turn off kitchen lights", "is the garage open?") are resolved in microseconds
//! and the whole local path avoids LLM latency entirely. Latency is the first reason; privacy is
//! the second: a transcript only ever leaves this adapter for an LLM in the fallback path.
//!
//! # Privacy: the transcript text leaves this adapter only under an explicit operator decision
//!
//! A voice transcript
//! is `private`: it is never delivered to an LLM adapter unless a grant names the schema, and
//! that grant is the user's consent. This adapter therefore sends transcript text to the
//! configured agent fallback only as an explicit [`AgentFallbackRequest`] on the fallback path,
//! under a `BusAction::Request` grant this adapter declares for exactly that path and schema, and
//! only when the operator set
//! [`AgentFallbackConfig::allow_transcript_disclosure`] to `true`. With the default (`false`)
//! [`IntentAdapter::new`] **refuses** the configuration outright.
//!
//! What that flag cannot do is make the disclosure private. `wrath-core` implements the
//! `ephemeral` half of invariant 11 as a hard invariant but does **not** implement a `private`
//! label, so there is no core mechanism that would stop a Recorder granted the fallback's
//! path and schema from storing the request, and no mechanism that stops an Agent-class
//! subscriber from reading it. The fallback schema cannot simply be made `ephemeral`, because
//! core denies every `ephemeral` schema to `SubscriberClass::Agent` principals, which is the
//! very class the fallback exists to talk to. This is a deliberate, documented gap: the
//! transcript needs `private` semantics that core does not yet have, and closing it needs a
//! decision record, which is out of scope for this crate. Enabling the fallback is therefore an
//! explicit operator decision that makes every unmatched utterance storable and visible to the
//! agent; the mitigation available today is to keep a Recorder's capture grant away from the
//! fallback path.
//!
//! # Safety: an LLM-proposed action is always re-guarded as unverified
//!
//! An action proposed by the fallback is re-run through [`crate::guard`] with `llm_derived: true`
//! and with [`crate::guard::effective_speaker`], so an LLM can never vouch for a speaker and can
//! never actuate a `SafetyClass::Critical` target: the guard downgrades such a speaker, and an
//! `Ask` verdict on an LLM-proposed action is treated as a refusal, never as a submission. The
//! proposed action is also checked against the target's [`TargetKind`] with
//! [`crate::matcher::action_allowed_for_kind`] before the guard runs, and the proposed path is
//! resolved only against the targets that were actually listed in the request. This is the
//! defence invariant 9 describes against prompt injection through untrusted text: taint follows
//! the causal chain. A satellite transcript cannot drive an LLM-proposed actuation or start
//! an approval. Ordinary local matches can still change a normal device.
//!
//! # Safety: who may claim to be verified
//!
//! A `Verified` [`SpeakerClaim`] is data in a payload, and the payload originates at an
//! `ExternalUntrusted` satellite. This adapter therefore honours a `Verified` claim only when
//! the transcript event's **emitter principal** appears in
//! [`IntentConfig::verified_speaker_emitters`] **and** the event's provenance is not
//! `llm_derived`; in every other case the claim is downgraded to `Unverified` before the guard
//! sees it (the claimed principal is kept as data). The list defaults to **empty**, so with the
//! default configuration no payload claim can authorise a Critical actuation. Adding a principal
//! is a deliberate act: it should name a real speaker-verification adapter, never a satellite and
//! never an agent. [`IntentConfig::validate`] enforces the part it can: it refuses the root
//! principal and refuses this crate's own four adapter principals together with anything mounted
//! beneath them, so an operator cannot accidentally trust the satellite whose claim is being
//! judged, the speech-to-text adapter that forwards a wake's claim verbatim for any emitter under
//! its glob, or a stage downstream of the transcript.
//!
//! # Safety: a Critical target is refused, or submitted only after Ask is proven
//!
//! The effective safety class of a target is the stricter of the operator's declared class and the
//! class the bus schema registry reports for the target's request schema. A schema that is not
//! registered, or not visible to this principal, is treated as `SafetyClass::Critical` (fail
//! closed). [`crate::guard`] then blocks a Critical actuation for an unverified speaker under
//! [`CriticalVoicePolicy::Refuse`], or returns `Ask` under [`CriticalVoicePolicy::Ask`].
//!
//! `Ask` is a verdict about what *should* happen, not a guarantee about what the bus will do, so
//! this adapter never relies on it. For every target whose configured safety is Critical it
//! declares its `Request` grant with [`GrantEffect::Ask`], and on the offline-match path, before
//! submitting a request to a target whose effective class is Critical, it proves, from its own
//! grants read through the public session API, that the grant requires `Ask`: every grant of
//! this principal that matches `(BusAction::Request, target path, request schema)` must be `Ask`,
//! and at least one must exist. If that cannot be proven nothing is submitted and the refusal is
//! emitted with [`REASON_CRITICAL_ASK_UNAVAILABLE`]. An incidental bus downgrade — which only
//! applies to a registry-Critical schema on a Thing mounted after the grant, and never to an
//! operator-declared Critical target on a Standard schema — is never the control.
//! The hub checks the exact command again before the adapter announces an approval.
//!
//! # Safety: reading a Critical target's answer needs an operator-approved pin
//!
//! `wrath-core` delivers a correlated `Response` only to a requester whose `Receive` decision on
//! `(target path, request schema)` is `Allow`. On a `SafetyClass::Critical` request schema a
//! non-`ThingId`-pinned `Allow` grant is downgraded to `Ask` whenever the Thing was mounted after
//! the grant, and the bus then replaces the answer with a synthetic `Denied` rejection — so a
//! human-approved actuation would be reported to the room as "That was denied." even though it
//! happened. Reading a Critical target's answer is therefore an explicit operator decision: before
//! submitting to a target whose effective class is Critical this adapter checks, through
//! `session.list_grants()`, that it holds a `Receive` grant for `(target path, request schema)`
//! that is `Allow` **and** pinned to the target's immutable `ThingId`
//! ([`GrantTarget::Thing`]). Without that pin nothing is submitted and
//! [`REASON_CRITICAL_ANSWER_GRANT_UNPINNED`] is emitted with a reply asking the operator to
//! approve this adapter's read access. Every [`IntentTarget`] whose effective class may be
//! Critical therefore needs that pin; see [`IntentTarget`] and [`IntentAdapter::build`].
//!
//! # Safety: an LLM-proposed request never opens an approval prompt
//!
//! An LLM cannot ask a human to approve on its behalf, so the agent-fallback path refuses
//! outright — with [`REASON_AGENT_ACTION_ON_CRITICAL`] — any proposed request whose target has an
//! effective class of Critical, whatever the guard says. There is no `Ask` proof and no
//! submission on that path for a Critical target.
//!
//! # Audit: the decision, not the words
//!
//! The request payload ([`VoiceActuation`]) carries only the action and the wake id; the audit
//! record (speaker claim, route, reason, target) lives in the `ephemeral` `voice.intent@1` event.
//! The two are **not** linked by `caused_by`: a request is derived from the *transcript* event,
//! so its `caused_by` points at the transcript, and [`VoiceIntent`] carries no correlation id.
//! What links them is the `wake_id` both carry and the `trace_id` the bus copies along the causal
//! chain, so an audit reader joins a `voice.intent@1` to its request by `wake_id` and `trace_id`.
//! No digest of the utterance travels anywhere: the grammar is small enough that a digest would be
//! reversible by enumeration.
//!
//! # Taint is inherited, never laundered
//!
//! Every `voice.intent@1` is built with [`Event::derived_from`] on the transcript event itself, so
//! the causality envelope and the monotonic provenance of the transcript (an
//! `external_untrusted` satellite, invariant 9) carry into the intent and cannot be cleared by this
//! adapter. Requests are derived the same way, so a tainted transcript cannot produce a clean
//! actuation request.
//!
//! # Logging
//!
//! No transcript text, no agent reply text and no payload-derived string is ever logged. An
//! LLM-proposed target path is validated (length cap plus [`Path::new`]) before anything is done
//! with it, and a rejected path is reported only as "rejected", never printed. Errors raised
//! while parsing an untrusted payload are logged as a fixed message, never as the error value,
//! because a deserialiser error can quote the payload it failed on.
//!
//! # Bounded by construction
//!
//! At most [`MAX_INTENT_TARGETS`] targets, [`MAX_ALIASES_PER_TARGET`] aliases each,
//! [`MAX_INFLIGHT_TRANSCRIPTS`] transcripts in flight, [`MAX_REQUEST_DEADLINE_MS`] per request and
//! [`MAX_AGENT_DEADLINE_MS`] for the fallback. Every string that arrives from the bus or from an
//! LLM is length-capped and stripped of control characters before use; nothing is truncated into a
//! security decision. Nothing in this module panics: there is no `unwrap`, no indexing and no
//! arithmetic that can overflow.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;
use wrath_adapter_sdk::schemas as sdk_schemas;
use wrath_adapter_sdk::{AdapterApp, AdapterRuntime, SdkResult, ThingHandle};
use wrath_adapter_sdk::wrath_core::{
    monotonic_utc_now, AdapterContext, BusAction, Causality, Delivery, DeliveryClass, Event,
    EventKind, Grant, GrantConstraints, GrantEffect, GrantTarget, Origin, Path, PathGlob,
    PrincipalId, RejectionReason, SafetyClass, SchemaName, SchemaPattern, ThingId,
};
use uuid::Uuid;

use crate::error::{VoiceError, VoiceResult};
use crate::guard::{
    effective_speaker, evaluate, is_actuation, stricter_safety, CriticalVoicePolicy, GuardDecision,
    GuardInput, REPLY_ASK, REPLY_BLOCKED, REPLY_BUSY, REPLY_DENIED, REPLY_DONE, REPLY_FAILED,
    REPLY_NO_MATCH, REPLY_READ_ACCESS, REPLY_UNKNOWN,
};
use crate::matcher::{action_allowed_for_kind, IntentMatcher, LocalIntent, MatcherTarget, TargetKind};
use crate::schemas::{
    voice_intent, voice_intent_schema, voice_transcript, voice_transcript_schema, IntentAction,
    IntentRoute, SpeakerClaim, SpeakerTrust, VoiceActuation, VoiceIntent, VoiceTranscript,
    MAX_LABEL_LEN, MAX_REPLY_CHARS, MAX_UTTERANCE_CHARS,
};

/// Maximum number of targets one intent adapter may be configured with.
///
/// The matcher is a pure grammar over a bounded target table, and every fallback request lists the
/// allowed targets, so this cap bounds both the per-transcript work and the fallback payload.
pub const MAX_INTENT_TARGETS: usize = 64;

/// Default acceptance deadline, in milliseconds, for an actuation or query request.
pub const DEFAULT_REQUEST_DEADLINE_MS: u64 = 5_000;

/// Hard upper bound, in milliseconds, on a configured request deadline.
pub const MAX_REQUEST_DEADLINE_MS: u64 = 60_000;

/// Hard upper bound, in milliseconds, on the agent fallback deadline.
pub const MAX_AGENT_DEADLINE_MS: u64 = 30_000;

/// Maximum number of characters kept from an agent fallback reply.
pub const MAX_AGENT_REPLY_CHARS: usize = 1_000;

/// Default deadline, in milliseconds, for the agent fallback.
pub const DEFAULT_AGENT_DEADLINE_MS: u64 = 5_000;

/// Maximum number of spoken aliases one target may declare.
pub const MAX_ALIASES_PER_TARGET: usize = 8;

/// Maximum number of characters in a configured path or glob string.
pub const MAX_PATH_CHARS: usize = 256;

/// Maximum number of transcripts processed concurrently.
///
/// One slow target must never delay the next transcript, so each transcript runs in its own task;
/// this cap keeps a burst of transcripts from spawning unbounded work.
pub const MAX_INFLIGHT_TRANSCRIPTS: usize = 16;

/// Capacity of the reliable transcript subscription queue.
pub const TRANSCRIPT_QUEUE_CAPACITY: usize = 64;

/// Lifetime, in seconds, of the capability token used to read the bus schema registry and to
/// prove the `Ask` decision from this adapter's own grants.
pub const REGISTRY_TOKEN_TTL_SECS: u64 = 30;

/// How long, in milliseconds, a snapshot of the bus registry view (schema safety classes and
/// resolved Thing ids) may be reused before it is rebuilt.
///
/// The view is a cache, not a decision: the `Ask` proof and the grant list are always read
/// fresh, so a grant change can never be missed behind this window.
pub const REGISTRY_VIEW_TTL_MS: u64 = 500;

/// Extra time, in milliseconds, allowed beyond a request's own deadline before this adapter gives
/// up on it, so a bus rejection that arrives just after the deadline is still observed.
pub const REQUEST_TIMEOUT_SLACK_MS: u64 = 1_000;

/// Maximum size, in bytes, of an agent fallback response payload this adapter will parse.
pub const MAX_AGENT_RESPONSE_BYTES: usize = 16 * 1024;

/// Maximum number of characters in a state token read from a target's response payload.
pub const MAX_STATE_TOKEN_CHARS: usize = 32;

/// Manifest name (and `/adapters/<name>` principal suffix) of the intent adapter.
const ADAPTER_NAME: &str = "wrath-adapter-voice-intent";

/// Principals of this crate's own four adapters, which may never appear in
/// [`IntentConfig::verified_speaker_emitters`].
///
/// The satellite is the untrusted party whose claim is being judged; the speech-to-text adapter
/// forwards a wake's claim verbatim for a wake from **any** emitter under its subscription glob,
/// so trusting it would trust every principal able to emit `voice.wake@1`; and the intent and
/// text-to-speech adapters sit downstream of the transcript rather than being independent
/// evidence about who is in the room. Anything mounted beneath one of these principals is
/// rejected too, because it inherits the same position in the pipeline.
const OWN_ADAPTER_PRINCIPALS: [&str; 4] = [
    "/adapters/wrath-adapter-voice-satellite",
    "/adapters/wrath-adapter-voice-stt",
    "/adapters/wrath-adapter-voice-intent",
    "/adapters/wrath-adapter-voice-tts",
];

/// Returns the [`PrincipalId`] this crate's intent adapter runs as, `/adapters/wrath-adapter-voice-intent`.
///
/// Grants in the adapter's manifest are stamped when [`IntentAdapter::build`] runs, so a caller
/// that must install an operator grant for this adapter **before** its grants exist (for example a
/// test that mounts the target Things first, so they are older than the grants) can derive the
/// principal with this function instead of building the app to read it back.
pub fn adapter_principal() -> VoiceResult<PrincipalId> {
    PrincipalId::new(format!("/adapters/{ADAPTER_NAME}")).map_err(VoiceError::Core)
}

/// Returns `true` when `principal` is one of this crate's own adapters or is mounted beneath one.
fn is_own_voice_principal(principal: &PrincipalId) -> bool {
    let candidate = &principal.0;
    OWN_ADAPTER_PRINCIPALS.iter().any(|own| {
        Path::new(own).is_ok_and(|parsed| candidate == &parsed || candidate.is_under(&parsed))
    })
}

/// Spoken answer when a target's response payload does not answer the question.
const UNKNOWN_ANSWER: &str = "I couldn't tell.";

/// Reason recorded when an unverified speaker may not even query a Critical target.
pub const REASON_CRITICAL_QUERY_UNVERIFIED: &str = "critical_query_unverified_speaker";

/// Reason recorded when the bus schema registry could not be read.
pub const REASON_REGISTRY_UNAVAILABLE: &str = "registry_unavailable";

/// Reason recorded when the matcher names a target that is not configured.
pub const REASON_TARGET_NOT_CONFIGURED: &str = "target_not_configured";

/// Reason recorded when the agent fallback proposed a target this adapter does not serve, or a
/// target that was not among the targets sent to it.
pub const REASON_AGENT_TARGET_NOT_ALLOWED: &str = "agent_target_not_allowed";

/// Reason recorded when the agent fallback proposed a target path that is not a valid Wrath path
/// or is longer than [`MAX_PATH_CHARS`].
pub const REASON_AGENT_TARGET_PATH_INVALID: &str = "agent_target_path_invalid";

/// Reason recorded when the agent fallback proposed an action the target's [`TargetKind`] does
/// not accept.
pub const REASON_AGENT_ACTION_KIND_NOT_ALLOWED: &str = "agent_action_kind_not_allowed";

/// Reason recorded when this adapter could not prove that the bus decision for a Critical target
/// would be `Ask`, so nothing was submitted.
pub const REASON_CRITICAL_ASK_UNAVAILABLE: &str = "critical_target_ask_unavailable";

/// Reason recorded when this adapter holds no `Receive` grant for a Critical target's answer that
/// is both `Allow` and pinned to the target's immutable `ThingId`, so nothing was submitted.
///
/// `wrath-core` downgrades a non-pinned `Allow` `Receive` grant on a `SafetyClass::Critical`
/// schema for a Thing mounted after the grant and then replaces the answer with a synthetic
/// `Denied` rejection; pinning it to the `ThingId` is the operator's explicit approval of this
/// adapter reading that target's answers.
pub const REASON_CRITICAL_ANSWER_GRANT_UNPINNED: &str = "critical_target_answer_grant_unpinned";

/// Reason recorded when the in-flight transcript backlog is full and a transcript had to be
/// refused instead of processed.
pub const REASON_BACKLOG_FULL: &str = "intent_backlog_full";

/// Reason recorded when the agent fallback proposed an action without naming a target.
pub const REASON_AGENT_ACTION_WITHOUT_TARGET: &str = "agent_action_without_target";

/// Reason recorded when an LLM-proposed action would have needed human approval.
pub const REASON_AGENT_ACTION_NEEDS_APPROVAL: &str = "llm_action_requires_human_approval";

/// Reason recorded when the agent fallback proposed a request against a target whose effective
/// safety class is Critical.
///
/// An LLM cannot ask a human to approve on its behalf, so no approval prompt is opened and
/// nothing is submitted: the agent path refuses every Critical target outright rather than
/// proving `Ask`.
pub const REASON_AGENT_ACTION_ON_CRITICAL: &str = "llm_action_on_critical_target";

/// Reason recorded when the agent fallback could not be reached or answered nothing usable.
pub const REASON_AGENT_UNAVAILABLE: &str = "agent_unavailable";

/// Payload keys read from a target owner's response, in deterministic order.
const ANSWER_KEYS: [&str; 4] = ["on", "locked", "state", "position"];

/// One Thing this adapter may actuate or query, with the spoken names that select it.
///
/// # Required operator pin for a Critical target
///
/// When the **effective** safety class of this target is `SafetyClass::Critical` — the stricter of
/// [`IntentTarget::safety`] and the class the bus registry reports for
/// [`IntentTarget::request_schema`] — this adapter will not submit anything unless it also holds a
/// `BusAction::Receive` grant for `(path, request_schema)` that is `Allow` **and** pinned to the
/// target's immutable `ThingId` ([`GrantTarget::Thing`]). Without that pin the bus downgrades a
/// path-glob `Allow` on a Critical schema and answers a human-approved request with a synthetic
/// `Denied` rejection, so the room would hear a denial for an actuation that happened. The refusal
/// is emitted with [`REASON_CRITICAL_ANSWER_GRANT_UNPINNED`]. The pin is the operator's explicit
/// approval of this adapter reading that target's answers; see [`IntentAdapter::build`].
#[derive(Debug, Clone, PartialEq)]
pub struct IntentTarget {
    /// Path of the Thing to actuate, for example `/home/rooms/kitchen/lights/ceiling`.
    pub path: String,
    /// Spoken names for the Thing, already normalised to lowercase ASCII by [`IntentTarget::new`].
    pub aliases: Vec<String>,
    /// What kind of target this is, which decides the action grammar the matcher accepts.
    pub kind: TargetKind,
    /// The request schema the Thing's owner accepts.
    pub request_schema: SchemaName,
    /// The operator's declared safety class; combined with the bus registry's class, stricter wins.
    pub safety: SafetyClass,
}

impl IntentTarget {
    /// Builds a target, normalising every spoken alias to trimmed lowercase ASCII and validating
    /// the whole record.
    ///
    /// Normalising here keeps the matcher's alias table and the utterance grammar in the same
    /// alphabet, so a capitalised configuration entry cannot silently never match.
    pub fn new(
        path: impl Into<String>,
        kind: TargetKind,
        aliases: Vec<String>,
        request_schema: SchemaName,
        safety: SafetyClass,
    ) -> VoiceResult<Self> {
        let target = Self {
            path: path.into(),
            aliases: aliases
                .into_iter()
                .map(|alias| normalize_alias(&alias))
                .collect(),
            kind,
            request_schema,
            safety,
        };
        target.validate()?;
        Ok(target)
    }

    /// Validates the path, the alias count and every alias.
    pub fn validate(&self) -> VoiceResult<()> {
        if self.path.chars().count() > MAX_PATH_CHARS {
            return Err(VoiceError::InvalidConfig(format!(
                "target path exceeds {MAX_PATH_CHARS} characters"
            )));
        }
        let parsed = Path::new(self.path.as_str()).map_err(VoiceError::Core)?;
        if parsed.as_str() == "/" {
            return Err(VoiceError::InvalidConfig(
                "the root path is not a valid target".to_string(),
            ));
        }
        if self.aliases.len() > MAX_ALIASES_PER_TARGET {
            return Err(VoiceError::InvalidConfig(format!(
                "a target may declare at most {MAX_ALIASES_PER_TARGET} aliases"
            )));
        }
        for alias in &self.aliases {
            validate_alias(alias)?;
        }
        Ok(())
    }

    /// Projects this target into the pure matcher's target table.
    ///
    /// This is infallible because [`IntentTarget::validate`] has already enforced everything the
    /// matcher requires.
    pub fn matcher_target(&self) -> MatcherTarget {
        MatcherTarget {
            path: self.path.clone(),
            aliases: self.aliases.clone(),
            kind: clone_kind(&self.kind),
        }
    }
}

/// Configuration of the optional agent fallback: an LLM Thing this adapter may ask for help.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentFallbackConfig {
    /// Path of the agent Thing that answers fallback requests.
    pub path: String,
    /// Request schema the agent Thing accepts.
    pub request_schema: SchemaName,
    /// Deadline, in milliseconds, for one fallback request.
    pub deadline_ms: u64,
    /// Whether the operator accepts that unmatched utterances become storable and visible to the
    /// agent.
    ///
    /// Defaults to `false`, and [`IntentConfig::validate`] (and therefore
    /// [`IntentAdapter::new`]) refuses a configuration that enables the fallback without it.
    /// Setting it to `true` is an explicit operator decision: the verbatim transcript travels as
    /// the payload of a request on a **non-ephemeral** schema, and `wrath-core` fans a request out
    /// to every matching route, so any Recorder granted that path and schema stores the utterance
    /// and the agent sees it. `wrath-core` has no `private` label (invariant 11 defines one; core
    /// implements only `ephemeral`), and the schema cannot be made `ephemeral` because core denies
    /// every `ephemeral` schema to `SubscriberClass::Agent` principals. Closing that gap needs a
    /// decision record and a core change, which are out of scope here.
    pub allow_transcript_disclosure: bool,
}

impl AgentFallbackConfig {
    /// Builds a fallback configuration with the default deadline and transcript disclosure
    /// **disabled**, and validates it.
    ///
    /// The result is only usable once
    /// [`AgentFallbackConfig::with_transcript_disclosure`] has been set to `true`; see
    /// [`AgentFallbackConfig::allow_transcript_disclosure`].
    pub fn new(path: impl Into<String>, request_schema: SchemaName) -> VoiceResult<Self> {
        let config = Self {
            path: path.into(),
            request_schema,
            deadline_ms: DEFAULT_AGENT_DEADLINE_MS,
            allow_transcript_disclosure: false,
        };
        config.validate()?;
        Ok(config)
    }

    /// Declares that the operator accepts the transcript disclosure described on
    /// [`AgentFallbackConfig::allow_transcript_disclosure`].
    pub fn with_transcript_disclosure(mut self, allowed: bool) -> Self {
        self.allow_transcript_disclosure = allowed;
        self
    }

    /// Validates the fallback path and deadline. The disclosure decision is enforced by
    /// [`IntentConfig::validate`], which is what [`IntentAdapter::new`] calls.
    pub fn validate(&self) -> VoiceResult<()> {
        if self.path.chars().count() > MAX_PATH_CHARS {
            return Err(VoiceError::InvalidConfig(format!(
                "agent fallback path exceeds {MAX_PATH_CHARS} characters"
            )));
        }
        let parsed = Path::new(self.path.as_str()).map_err(VoiceError::Core)?;
        if parsed.as_str() == "/" {
            return Err(VoiceError::InvalidConfig(
                "the root path is not a valid agent fallback".to_string(),
            ));
        }
        if self.deadline_ms == 0 || self.deadline_ms > MAX_AGENT_DEADLINE_MS {
            return Err(VoiceError::InvalidConfig(format!(
                "agent fallback deadline must be within 1..={MAX_AGENT_DEADLINE_MS} ms"
            )));
        }
        Ok(())
    }
}

/// One target the agent fallback is allowed to name in its answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentTargetHint {
    /// Path of the target.
    pub path: String,
    /// Spoken names of the target, for the agent's benefit only.
    pub aliases: Vec<String>,
    /// What kind of target this is.
    pub kind: TargetKind,
    /// Effective safety class of the target, so the agent can see what it must not touch.
    pub safety: SafetyClass,
}

/// Request sent to the agent fallback when the local matcher found nothing.
///
/// This is the only place a transcript's text leaves this adapter, and it travels as a request
/// under a grant, never as a fact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentFallbackRequest {
    /// Wake identifier the transcript belongs to.
    pub wake_id: Uuid,
    /// The transcript text, capped at [`MAX_UTTERANCE_CHARS`].
    pub text: String,
    /// Who the satellite claimed the speaker was.
    pub speaker: SpeakerClaim,
    /// Targets the agent may name; a Critical target appears only for a verified speaker.
    pub allowed_targets: Vec<AgentTargetHint>,
}

/// Answer from the agent fallback: a proposed action, a spoken reply, or both.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentFallbackResponse {
    /// Text to speak back, if the agent only wanted to answer.
    pub reply_text: Option<String>,
    /// An action the agent proposes; always re-guarded as unverified before it is submitted.
    pub action: Option<IntentAction>,
    /// The target the proposed action applies to.
    pub target_path: Option<String>,
}

/// Configuration of the intent adapter.
#[derive(Debug, Clone, PartialEq)]
pub struct IntentConfig {
    /// Path prefix this adapter owns; no Things are mounted under it, but it is the manifest's
    /// `owned_prefix`.
    pub owned_prefix: String,
    /// Where `voice.transcript@1` is observed, for example `/home/**`.
    pub subscribe_glob: String,
    /// Where `voice.intent@1` is emitted, normally the same glob.
    pub emit_glob: String,
    /// Targets this adapter may actuate or query.
    pub targets: Vec<IntentTarget>,
    /// What to do with a Critical actuation from an unverified speaker.
    pub critical_policy: CriticalVoicePolicy,
    /// Optional agent fallback for utterances the local matcher does not understand.
    pub agent_fallback: Option<AgentFallbackConfig>,
    /// Acceptance deadline, in milliseconds, for actuation and query requests.
    pub request_deadline_ms: u64,
    /// When `false` (the default), an unverified speaker may not even query a Critical target.
    pub allow_unverified_queries: bool,
    /// Emitter principals whose `Verified` speaker claim this adapter is willing to believe.
    ///
    /// Empty by default: with the default configuration **no** payload claim can authorise a
    /// Critical actuation, because a claim is data in a payload that originates at an
    /// `ExternalUntrusted` satellite. Only a real speaker-verification adapter's principal
    /// belongs here, and adding one is a deliberate act.
    ///
    /// [`IntentConfig::validate`] refuses the root principal and refuses this crate's own four
    /// adapter principals (`/adapters/wrath-adapter-voice-satellite`, `-stt`, `-intent` and
    /// `-tts`) together with anything mounted beneath them: the satellite is the untrusted party
    /// whose claim is being judged, the speech-to-text adapter forwards a wake's claim verbatim
    /// for a wake from any emitter under its glob, and the intent and text-to-speech adapters are
    /// downstream of the transcript rather than independent evidence about the speaker.
    pub verified_speaker_emitters: Vec<PrincipalId>,
}

impl IntentConfig {
    /// Builds a configuration with the fail-closed defaults: refuse Critical actuations for
    /// unverified speakers, no agent fallback, [`DEFAULT_REQUEST_DEADLINE_MS`], unverified
    /// queries of a Critical target **refused**, and no trusted speaker-verification emitter.
    pub fn new(
        owned_prefix: impl Into<String>,
        subscribe_glob: impl Into<String>,
        emit_glob: impl Into<String>,
        targets: Vec<IntentTarget>,
    ) -> VoiceResult<Self> {
        let config = Self {
            owned_prefix: owned_prefix.into(),
            subscribe_glob: subscribe_glob.into(),
            emit_glob: emit_glob.into(),
            targets,
            critical_policy: CriticalVoicePolicy::Refuse,
            agent_fallback: None,
            request_deadline_ms: DEFAULT_REQUEST_DEADLINE_MS,
            allow_unverified_queries: false,
            verified_speaker_emitters: Vec::new(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the policy for a Critical actuation from an unverified speaker.
    pub fn with_critical_policy(mut self, policy: CriticalVoicePolicy) -> Self {
        self.critical_policy = policy;
        self
    }

    /// Enables the agent fallback. The configuration is re-validated by [`IntentConfig::validate`]
    /// and by [`IntentAdapter::build`], and is refused unless
    /// [`AgentFallbackConfig::allow_transcript_disclosure`] is `true`.
    pub fn with_agent_fallback(mut self, fallback: AgentFallbackConfig) -> Self {
        self.agent_fallback = Some(fallback);
        self
    }

    /// Sets the request deadline, rejecting zero and anything above [`MAX_REQUEST_DEADLINE_MS`].
    pub fn with_request_deadline(mut self, deadline_ms: u64) -> VoiceResult<Self> {
        if deadline_ms == 0 || deadline_ms > MAX_REQUEST_DEADLINE_MS {
            return Err(VoiceError::InvalidConfig(format!(
                "request deadline must be within 1..={MAX_REQUEST_DEADLINE_MS} ms"
            )));
        }
        self.request_deadline_ms = deadline_ms;
        Ok(self)
    }

    /// Sets whether an unverified speaker may query a Critical target. Defaults to `false`.
    pub fn with_unverified_queries(mut self, allowed: bool) -> Self {
        self.allow_unverified_queries = allowed;
        self
    }

    /// Names the emitter principals whose `Verified` speaker claim this adapter will believe.
    ///
    /// A transcript whose emitter is not in this list, or whose provenance is `llm_derived`, is
    /// treated as unverified however its payload claims otherwise. The list is capped at
    /// [`MAX_INTENT_TARGETS`] entries and validated by [`IntentConfig::validate`].
    pub fn with_verified_speaker_emitters(mut self, emitters: Vec<PrincipalId>) -> Self {
        self.verified_speaker_emitters = emitters;
        self
    }

    /// Validates the prefix, both globs, every target, the deadline, the fallback and the
    /// speaker-verification allowlist.
    pub fn validate(&self) -> VoiceResult<()> {
        validate_path_string("owned_prefix", self.owned_prefix.as_str())?;
        validate_glob_string("subscribe_glob", self.subscribe_glob.as_str())?;
        validate_glob_string("emit_glob", self.emit_glob.as_str())?;

        if self.targets.len() > MAX_INTENT_TARGETS {
            return Err(VoiceError::InvalidConfig(format!(
                "at most {MAX_INTENT_TARGETS} targets may be configured"
            )));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for target in &self.targets {
            target.validate()?;
            if !seen.insert(target.path.as_str()) {
                return Err(VoiceError::InvalidConfig(format!(
                    "target path '{}' is configured twice",
                    target.path
                )));
            }
        }

        if self.request_deadline_ms == 0 || self.request_deadline_ms > MAX_REQUEST_DEADLINE_MS {
            return Err(VoiceError::InvalidConfig(format!(
                "request deadline must be within 1..={MAX_REQUEST_DEADLINE_MS} ms"
            )));
        }
        if let Some(fallback) = &self.agent_fallback {
            fallback.validate()?;
            if !fallback.allow_transcript_disclosure {
                return Err(VoiceError::InvalidConfig(
                    "the agent fallback is refused: enabling it copies the verbatim transcript \
                     into a request on a non-ephemeral schema, which makes every unmatched \
                     utterance storable and visible to the agent. Set \
                     AgentFallbackConfig::allow_transcript_disclosure to true to accept that."
                        .to_string(),
                ));
            }
        }
        if self.verified_speaker_emitters.len() > MAX_INTENT_TARGETS {
            return Err(VoiceError::InvalidConfig(format!(
                "at most {MAX_INTENT_TARGETS} verified speaker emitters may be configured"
            )));
        }
        for emitter in &self.verified_speaker_emitters {
            if emitter.is_root() {
                return Err(VoiceError::InvalidConfig(
                    "the root principal is not a speaker-verification adapter".to_string(),
                ));
            }
            if is_own_voice_principal(emitter) {
                return Err(VoiceError::InvalidConfig(format!(
                    "'{emitter}' is one of this crate's own voice adapters or is mounted beneath \
                     one, so it cannot be trusted as a speaker-verification emitter: the \
                     satellite is the untrusted party whose claim is being judged, the \
                     speech-to-text adapter forwards a wake's claim verbatim for a wake from any \
                     emitter under its glob, and the intent and text-to-speech adapters are \
                     downstream of the transcript"
                )));
            }
        }
        Ok(())
    }
}

/// Shared, immutable state of a running intent adapter.
pub struct IntentState {
    /// The pure offline matcher built from the configured targets.
    pub matcher: IntentMatcher,
    /// The validated configuration this adapter was built from.
    pub config: IntentConfig,
    /// Every configured target, indexed by path, for lookups by other stages and by tools.
    pub targets_by_path: BTreeMap<String, IntentTarget>,
    /// Short-lived cache of the bus registry view, rebuilt at most every
    /// [`REGISTRY_VIEW_TTL_MS`]. Never used for a grant decision.
    registry_cache: Mutex<Option<(Instant, Arc<RegistryView>)>>,
}

impl fmt::Debug for IntentState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntentState")
            .field("config", &self.config)
            .field("target_count", &self.targets_by_path.len())
            .finish_non_exhaustive()
    }
}

/// The intent adapter: a validated configuration plus the matcher built from it.
pub struct IntentAdapter {
    config: IntentConfig,
    matcher: IntentMatcher,
}

impl fmt::Debug for IntentAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntentAdapter")
            .field("config", &self.config)
            .field("target_count", &self.matcher.target_count())
            .finish()
    }
}

impl IntentAdapter {
    /// Validates `config` and builds the offline matcher from its targets.
    ///
    /// A configured agent fallback is refused unless
    /// [`AgentFallbackConfig::allow_transcript_disclosure`] is `true`; see that field for why.
    pub fn new(config: IntentConfig) -> VoiceResult<Self> {
        config.validate()?;
        let matcher_targets: Vec<MatcherTarget> = config
            .targets
            .iter()
            .map(IntentTarget::matcher_target)
            .collect();
        let matcher = IntentMatcher::new(matcher_targets)?;
        Ok(Self { config, matcher })
    }

    /// Returns the validated configuration.
    pub fn config(&self) -> &IntentConfig {
        &self.config
    }

    /// Builds the runnable [`AdapterApp`]: no egress, the two schemas this adapter speaks
    /// registered, a `Receive` grant on the transcript glob, an `Emit` grant on the intent glob,
    /// and per target one `Request` grant plus `Receive` grants for the target's own answer and
    /// for `adapter.error@1`.
    ///
    /// The `Request` grant's effect follows the target's **configured** safety class: `Ask` for a
    /// target the operator declared Critical, `Allow` otherwise.
    ///
    /// # `deny_tainted_llm` is split by configured safety class
    ///
    /// A `Request` grant for a target the operator declared Critical also carries
    /// `deny_tainted_llm: true`, so the bus itself refuses an LLM-proposed action on that target as
    /// defence in depth behind the guard. A grant for a Standard target carries no such
    /// constraint, and neither does the agent-fallback grant: every transcript descends from an
    /// `ExternalUntrusted` satellite, so a taint refusal on a Standard target would deny **every**
    /// LLM-proposed action there, not only unsafe ones. For a Standard target the guard plus
    /// provenance are the controls: the proposed action is re-guarded as unverified, the target
    /// kind is checked, the target must have been listed in the request, and the request keeps the
    /// transcript's taint.
    ///
    /// # The `Receive` grants and the required pin
    ///
    /// The `Receive` grants are what let this adapter read the correlated `Response` to a request
    /// it submitted; `wrath-core` denies the response to a requester without one. They are path
    /// globs, which is enough for a Standard target. For a target whose effective class is
    /// Critical the operator must additionally pin an `Allow` `Receive` grant to the target's
    /// immutable `ThingId`; without it this adapter refuses to submit and emits
    /// [`REASON_CRITICAL_ANSWER_GRANT_UNPINNED`]. See [`IntentTarget`].
    pub fn build(self) -> VoiceResult<AdapterApp<IntentState>> {
        let Self { config, matcher } = self;
        config.validate()?;

        let mut targets_by_path = BTreeMap::new();
        for target in &config.targets {
            targets_by_path.insert(target.path.clone(), target.clone());
        }
        let state = IntentState {
            matcher,
            config,
            targets_by_path,
            registry_cache: Mutex::new(None),
        };

        let principal = adapter_principal()?;
        let critical_constraints = GrantConstraints {
            deny_tainted_llm: true,
            ..GrantConstraints::default()
        };

        let mut builder = AdapterApp::builder(ADAPTER_NAME, state.config.owned_prefix.as_str())
            .map_err(VoiceError::Sdk)?
            .version(env!("CARGO_PKG_VERSION"))
            .egress_none()
            .register_schema(voice_transcript_schema())
            .register_schema(voice_intent_schema())
            .emit_schema(voice_intent());

        builder = builder
            .allow_receive(
                state.config.subscribe_glob.as_str(),
                SchemaPattern::Exact(voice_transcript()),
            )
            .map_err(VoiceError::Sdk)?;
        builder = builder
            .allow_emit(
                state.config.emit_glob.as_str(),
                SchemaPattern::Exact(voice_intent()),
            )
            .map_err(VoiceError::Sdk)?;
        // Invariant 1 (the owner-fact rule): a `Fact` may only be emitted by the owner of the Thing
        // it lands on, so this adapter emits `voice.intent@1` on a Thing of its own rather than on
        // the satellite's. The waking satellite travels in [`VoiceIntent::satellite_path`].
        builder = builder
            .mount_thing(
                state.config.owned_prefix.as_str(),
                vec![voice_intent()],
                Vec::new(),
            )
            .map_err(VoiceError::Sdk)?;

        for target in &state.config.targets {
            let configured_critical = target.safety == SafetyClass::Critical;
            let effect = if configured_critical {
                GrantEffect::Ask
            } else {
                GrantEffect::Allow
            };
            let mut request_grant = Grant::new(
                principal.clone(),
                BusAction::Request,
                GrantTarget::PathGlob(
                    PathGlob::new(target.path.as_str()).map_err(VoiceError::Core)?,
                ),
                SchemaPattern::Exact(target.request_schema.clone()),
                effect,
                PrincipalId::root(),
            );
            if configured_critical {
                request_grant = request_grant.with_constraints(critical_constraints.clone());
            }
            builder = builder.grant(request_grant);
            // `wrath-core` delivers a correlated Response only to a requester that holds
            // `BusAction::Receive` on the request's own `(path, schema)`; without it the bus
            // replaces the answer with a synthetic `Denied` rejection. A `Request` grant alone
            // is therefore not enough to read the answer to a request this adapter submitted.
            builder = builder
                .allow_receive(
                    target.path.as_str(),
                    SchemaPattern::Exact(target.request_schema.clone()),
                )
                .map_err(VoiceError::Sdk)?;
            // A handler error comes back as a correlated `adapter.error@1` response, which needs
            // its own Receive grant on the same path.
            builder = builder
                .allow_receive(
                    target.path.as_str(),
                    SchemaPattern::Exact(sdk_schemas::adapter_error()),
                )
                .map_err(VoiceError::Sdk)?;
        }
        if let Some(fallback) = &state.config.agent_fallback {
            // No `deny_tainted_llm` here: the fallback exists to be answered by an agent, and a
            // taint refusal would make it permanently unusable because every transcript is
            // tainted by the satellite it came from.
            builder = builder.grant(Grant::new(
                principal.clone(),
                BusAction::Request,
                GrantTarget::PathGlob(
                    PathGlob::new(fallback.path.as_str()).map_err(VoiceError::Core)?,
                ),
                SchemaPattern::Exact(fallback.request_schema.clone()),
                GrantEffect::Allow,
                PrincipalId::root(),
            ));
            // Same contract as above, for the fallback's answer.
            builder = builder
                .allow_receive(
                    fallback.path.as_str(),
                    SchemaPattern::Exact(fallback.request_schema.clone()),
                )
                .map_err(VoiceError::Sdk)?;
            builder = builder
                .allow_receive(
                    fallback.path.as_str(),
                    SchemaPattern::Exact(sdk_schemas::adapter_error()),
                )
                .map_err(VoiceError::Sdk)?;
        }

        let app = builder
            .with_state(state)
            .on_run(|rt| async move { run_transcript_loop(&rt).await })
            .build()
            .map_err(VoiceError::Sdk)?;
        Ok(app)
    }
}

/// Builds the spoken answer for a [`IntentAction::Query`] from the target owner's response
/// payload, and the completion confirmation for any other action.
///
/// Pure and total: it reads the payload with [`Value::get`] only, accepts only the exact keys
/// `on`, `locked`, `state` and `position` in that order for a query, caps the produced sentence at
/// [`MAX_REPLY_CHARS`], and returns [`UNKNOWN_ANSWER`] when the payload answers nothing. For a
/// non-query action it returns [`REPLY_DONE`] only when the payload positively reports completion
/// (see [`payload_reports_completion`]) and [`REPLY_UNKNOWN`] otherwise. No payload shape can make
/// it panic.
pub fn answer_from_response(action: &IntentAction, alias: &str, payload: &Value) -> String {
    if !matches!(action, IntentAction::Query { .. }) {
        return if payload_reports_completion(payload) {
            REPLY_DONE.to_string()
        } else {
            REPLY_UNKNOWN.to_string()
        };
    }

    let cleaned = cap_chars(&strip_control(alias), MAX_LABEL_LEN);
    let subject = match cleaned.trim() {
        "" => "that".to_string(),
        trimmed => trimmed.to_string(),
    };

    for key in ANSWER_KEYS {
        let Some(value) = payload.get(key) else {
            continue;
        };
        if let Some(sentence) = sentence_for(key, value, subject.as_str()) {
            return cap_chars(&sentence, MAX_REPLY_CHARS);
        }
    }
    UNKNOWN_ANSWER.to_string()
}

/// Turns one accepted payload key into a spoken sentence, or `None` when the value does not
/// answer the question.
fn sentence_for(key: &str, value: &Value, subject: &str) -> Option<String> {
    match key {
        "on" => match value {
            Value::Bool(true) => Some(format!("The {subject} is on.")),
            Value::Bool(false) => Some(format!("The {subject} is off.")),
            _ => None,
        },
        "locked" => match value {
            Value::Bool(true) => Some(format!("The {subject} is locked.")),
            Value::Bool(false) => Some(format!("The {subject} is unlocked.")),
            _ => None,
        },
        "state" => {
            let Value::String(raw) = value else {
                return None;
            };
            let token = raw.trim();
            if token.is_empty() || token.chars().count() > MAX_STATE_TOKEN_CHARS {
                return None;
            }
            let allowed = token
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, ' ' | '-' | '_'));
            if !allowed {
                return None;
            }
            Some(format!("The {subject} is {token}."))
        }
        "position" => {
            let number = value.as_f64()?;
            if !number.is_finite() || !(0.0..=100.0).contains(&number) {
                return None;
            }
            let percent = number.round().clamp(0.0, 100.0) as u64;
            Some(format!("The {subject} is at {percent}%."))
        }
        _ => None,
    }
}

/// One target as the bus currently sees it: the configured record, its effective safety class and
/// the Thing id its path resolves to.
struct TargetView {
    target: IntentTarget,
    safety: SafetyClass,
    thing_id: Option<ThingId>,
}

/// The registry's view of every configured target plus the agent fallback's Thing id.
struct RegistryView {
    targets: Vec<TargetView>,
    fallback_thing_id: Option<ThingId>,
}

impl RegistryView {
    /// Finds the view for `path`.
    fn find(&self, path: &str) -> Option<&TargetView> {
        self.targets.iter().find(|view| view.target.path == path)
    }
}

/// Mints a capability token scoped to exactly one configured path and schema, and opens a
/// session with it.
///
/// The scope is deliberately narrow: the registry read and the `Ask` proof only ever look at
/// this adapter's own configured target paths and their request schemas, so a token is never
/// minted for `/**` and every schema.
fn scoped_session(
    ctx: &AdapterContext,
    path: &str,
    schema: &SchemaName,
) -> VoiceResult<wrath_adapter_sdk::wrath_core::PrincipalSession> {
    let glob = PathGlob::new(path).map_err(VoiceError::Core)?;
    let token = ctx
        .mint_stream_token(
            GrantTarget::PathGlob(glob),
            SchemaPattern::Exact(schema.clone()),
            REGISTRY_TOKEN_TTL_SECS,
        )
        .map_err(VoiceError::Core)?;
    ctx.open_session(&token).map_err(VoiceError::Core)
}

/// Reads the bus schema registry and the path tree through the public capability-token session.
///
/// A request schema that is not registered, or not visible to this principal, is treated as
/// `SafetyClass::Critical`: an unknown schema is never assumed to be harmless.
fn registry_view(ctx: &AdapterContext, config: &IntentConfig) -> VoiceResult<RegistryView> {
    let mut targets = Vec::with_capacity(config.targets.len());
    for target in &config.targets {
        let session = scoped_session(ctx, target.path.as_str(), &target.request_schema)?;
        // Fail closed: an unreadable registry makes every target Critical.
        let schemas = session.list_schemas().unwrap_or_default();
        let registry_class = schemas
            .iter()
            .find(|schema| schema.name == target.request_schema)
            .map(|schema| schema.safety)
            .unwrap_or(SafetyClass::Critical);
        let safety = stricter_safety(target.safety, registry_class);
        let thing_id = Path::new(target.path.as_str())
            .ok()
            .and_then(|parsed| session.resolve_path(&parsed));
        targets.push(TargetView {
            target: target.clone(),
            safety,
            thing_id,
        });
    }

    let fallback_thing_id = match &config.agent_fallback {
        Some(fallback) => {
            let session = scoped_session(ctx, fallback.path.as_str(), &fallback.request_schema)?;
            Path::new(fallback.path.as_str())
                .ok()
                .and_then(|parsed| session.resolve_path(&parsed))
        }
        None => None,
    };

    Ok(RegistryView {
        targets,
        fallback_thing_id,
    })
}

/// Returns the registry view, rebuilding it at most once every [`REGISTRY_VIEW_TTL_MS`].
///
/// The cache bounds the per-transcript work (one token and one registry read per configured
/// target, instead of one per transcript). It is never used for a grant decision: the `Ask`
/// proof below always reads the live grant table.
fn cached_registry_view(rt: &AdapterRuntime<IntentState>) -> VoiceResult<Arc<RegistryView>> {
    let state = rt.state();
    {
        let guard = state.registry_cache.lock();
        if let Some((built_at, view)) = guard.as_ref() {
            if built_at.elapsed() < Duration::from_millis(REGISTRY_VIEW_TTL_MS) {
                return Ok(Arc::clone(view));
            }
        }
    }
    let view = Arc::new(registry_view(rt.ctx(), &state.config)?);
    *state.registry_cache.lock() = Some((Instant::now(), Arc::clone(&view)));
    Ok(view)
}

/// The result of trying to prove that the bus will suspend a Critical request.
enum AskProof {
    /// Every matching `Request` grant is `Ask` and at least one exists; carries the Thing id the
    /// path currently resolves to.
    Proven(ThingId),
    /// The proof failed, so nothing may be submitted.
    Unavailable,
}

/// Proves, from this adapter's own grants, that a `Request` on `view`'s target will be decided
/// `Ask` by the bus.
///
/// The rule is deliberately stricter than the bus's own specificity ordering: **every**
/// non-expired grant of this principal that matches `(BusAction::Request, thing, path, schema)`
/// must be [`GrantEffect::Ask`], and at least one must exist. Any `Allow` or `Deny` match — for
/// example a narrower `Thing`-pinned `Allow` added by a policy adapter, which would outrank this
/// adapter's own path-glob `Ask` — makes the proof fail, because this adapter cannot tell from
/// the public API which grant the bus would pick.
///
/// The grant list and the Thing id are read fresh on every call, so a grant change can never be
/// hidden behind the registry cache.
fn prove_ask(rt: &AdapterRuntime<IntentState>, view: &TargetView) -> AskProof {
    let Ok(path) = Path::new(view.target.path.as_str()) else {
        return AskProof::Unavailable;
    };
    let Ok(session) = scoped_session(
        rt.ctx(),
        view.target.path.as_str(),
        &view.target.request_schema,
    ) else {
        return AskProof::Unavailable;
    };
    let Some(thing_id) = session.resolve_path(&path) else {
        return AskProof::Unavailable;
    };
    let Ok(grants) = session.list_grants() else {
        return AskProof::Unavailable;
    };

    let now = Utc::now();
    let mut matching = 0usize;
    for grant in &grants {
        if grant.action != BusAction::Request || grant.is_expired(now) {
            continue;
        }
        if !grant.target.matches(thing_id, &path) {
            continue;
        }
        if !grant.schema.matches(&view.target.request_schema) {
            continue;
        }
        matching = matching.saturating_add(1);
        if grant.effect != GrantEffect::Ask {
            return AskProof::Unavailable;
        }
    }
    if matching == 0 {
        return AskProof::Unavailable;
    }
    AskProof::Proven(thing_id)
}

/// Returns `true` when this adapter holds a `Receive` grant for `view`'s `(path, request schema)`
/// that is [`GrantEffect::Allow`] **and** pinned to `thing_id` with [`GrantTarget::Thing`].
///
/// `wrath-core` delivers a correlated `Response` only when the requester's `Receive` decision is
/// `Allow`. On a `SafetyClass::Critical` request schema a non-pinned `Allow` is downgraded to
/// `Ask` for a Thing mounted after the grant, and the bus then answers with a synthetic `Denied`
/// rejection — an approved actuation would be reported to the room as a denial. Requiring a
/// `ThingId` pin makes "this adapter may read this target's answers" an explicit operator
/// decision that no later mount can silently undo.
///
/// The grant list and the Thing id are read fresh on every call, so a grant change can never be
/// hidden behind the registry cache.
fn has_pinned_answer_grant(
    rt: &AdapterRuntime<IntentState>,
    view: &TargetView,
    thing_id: ThingId,
) -> bool {
    let Ok(path) = Path::new(view.target.path.as_str()) else {
        return false;
    };
    let Ok(session) = scoped_session(
        rt.ctx(),
        view.target.path.as_str(),
        &view.target.request_schema,
    ) else {
        return false;
    };
    if session.resolve_path(&path) != Some(thing_id) {
        return false;
    }
    let Ok(grants) = session.list_grants() else {
        return false;
    };

    let now = Utc::now();
    grants.iter().any(|grant| {
        grant.action == BusAction::Receive
            && grant.effect == GrantEffect::Allow
            && !grant.is_expired(now)
            && matches!(&grant.target, GrantTarget::Thing(pinned) if *pinned == thing_id)
            && grant.schema.matches(&view.target.request_schema)
    })
}

/// What happened when a request was submitted to a Thing's owner.
enum SubmitOutcome {
    /// The owner answered with this payload under a schema other than `adapter.error@1`.
    Answered(Value),
    /// The bus or a human approver denied the request.
    Denied,
    /// The outcome is unknown: a timeout, no route, a rate limit, or an answer that does not say
    /// whether the action happened (Invariant 6).
    Unknown,
    /// The request could not be submitted, a handler reported an error, or the answer was
    /// malformed.
    Failed,
}

/// Maps a synthetic bus rejection to the outcome this adapter reports.
///
/// `timeout`, `no_route` and `rate_limited` mean the outcome is unknown (Invariant 6); only an
/// explicit `denied` is a denial, and everything else is a failure.
fn outcome_for_rejection(reason: &RejectionReason) -> SubmitOutcome {
    match reason {
        RejectionReason::Denied { .. } => SubmitOutcome::Denied,
        RejectionReason::Timeout
        | RejectionReason::NoRoute
        | RejectionReason::RateLimited { .. } => SubmitOutcome::Unknown,
        RejectionReason::LoopDetected { .. } => SubmitOutcome::Failed,
    }
}

/// Everything one transcript needs while it is being handled.
struct Turn<'a> {
    rt: &'a AdapterRuntime<IntentState>,
    parent: &'a Event,
    transcript: &'a VoiceTranscript,
    /// The speaker claim this adapter is willing to act on, after the emitter allowlist has been
    /// applied. Never wider than [`VoiceTranscript::speaker`].
    speaker: SpeakerClaim,
    started: Instant,
    match_micros: u64,
}

impl<'a> Turn<'a> {
    /// A blank intent emission for this transcript, on this adapter's own Thing.
    fn emission(&self, route: IntentRoute) -> IntentEmission<'a> {
        IntentEmission {
            parent: self.parent,
            wake_id: self.transcript.wake_id,
            satellite_path: self.transcript.satellite_path.clone(),
            route,
            action: None,
            target_path: None,
            reason: None,
            reply_text: None,
            speaker: self.speaker.clone(),
            match_micros: self.match_micros,
            started: self.started,
        }
    }
}

/// One `voice.intent@1` about to be emitted.
struct IntentEmission<'a> {
    parent: &'a Event,
    wake_id: Uuid,
    /// Path of the satellite that woke, carried as data because this adapter emits on its own
    /// Thing (Invariant 1, the owner-fact rule).
    satellite_path: String,
    route: IntentRoute,
    action: Option<IntentAction>,
    target_path: Option<String>,
    reason: Option<String>,
    reply_text: Option<String>,
    speaker: SpeakerClaim,
    match_micros: u64,
    started: Instant,
}

/// Emits one `voice.intent@1` on this adapter's **own** Thing, causally derived from the
/// transcript event.
///
/// Invariant 1 (the owner-fact rule) forbids a `Fact` on a Thing owned by another principal, so
/// the intent never lands on the satellite's Thing; the waking satellite travels in
/// [`VoiceIntent::satellite_path`]. Deriving from the transcript keeps `trace_id`, hop budget and
/// monotonic provenance, so taint can never be laundered here.
///
/// The event is dropped (with a warning) when the intent does not validate, so an invalid intent
/// never reaches the bus. `total_micros` is measured from transcript receipt to this emit. No
/// error value is logged: a validation or serialisation error can quote the very payload this
/// adapter must never print.
fn emit_intent(rt: &AdapterRuntime<IntentState>, emission: IntentEmission<'_>) {
    let intent = VoiceIntent {
        wake_id: emission.wake_id,
        satellite_path: emission.satellite_path,
        route: emission.route,
        action: emission.action,
        target_path: emission.target_path,
        // A reason is a short machine-readable label, so it is capped at MAX_LABEL_LEN (what
        // `VoiceIntent::validate` enforces) rather than at the much larger reply-text cap:
        // capping it higher would build an intent the validator then refuses to emit.
        reason: emission
            .reason
            .map(|reason| cap_chars(&strip_control(&reason), MAX_LABEL_LEN)),
        reply_text: emission
            .reply_text
            .map(|reply| cap_chars(&strip_control(&reply), MAX_REPLY_CHARS)),
        speaker: emission.speaker,
        match_micros: emission.match_micros,
        total_micros: micros_since(emission.started),
        decided_at: monotonic_utc_now(),
    };
    if intent.validate().is_err() {
        tracing::warn!("Refused to pass on a voice command the hub could not read");
        return;
    }
    let payload = match serde_json::to_value(&intent) {
        Ok(value) => value,
        Err(_) => {
            tracing::warn!("could not serialise a voice intent");
            return;
        }
    };
    let Some(thing) = own_thing(rt) else {
        tracing::warn!("Voice control is not set up in the hub; dropping the voice command");
        return;
    };
    if thing
        .emit_caused_by(emission.parent, voice_intent(), payload)
        .is_err()
    {
        tracing::warn!("Could not pass on a voice command");
    }
}

/// This adapter's own mounted Thing, the only Thing it may emit `Fact`s on.
fn own_thing(rt: &AdapterRuntime<IntentState>) -> Option<ThingHandle> {
    rt.thing(rt.state().config.owned_prefix.as_str())
}

/// The speaker claim this adapter is willing to act on for one transcript event.
///
/// A `Verified` claim is only honoured when the event's emitter principal is listed in
/// [`IntentConfig::verified_speaker_emitters`] **and** the event's provenance is not
/// `llm_derived`. In every other case the claim is downgraded to [`SpeakerTrust::Unverified`]
/// and the claimed principal is kept as data, so the intent record still shows who was claimed
/// without the guard ever seeing a verified speaker.
fn trusted_speaker(config: &IntentConfig, event: &Event, transcript: &VoiceTranscript) -> SpeakerClaim {
    let claim = &transcript.speaker;
    if !claim.is_verified() {
        return claim.clone();
    }
    let emitter_allowed = config
        .verified_speaker_emitters
        .iter()
        .any(|allowed| allowed == &event.emitter);
    if emitter_allowed && !event.provenance().llm_derived {
        return claim.clone();
    }
    SpeakerClaim {
        claimed_principal: claim.claimed_principal.clone(),
        trust: SpeakerTrust::Unverified,
        confidence: claim.confidence,
    }
}

/// Subscribes to transcripts and hands each one to its own bounded task.
///
/// Every await here is raced against the adapter's shutdown signal. When the in-flight backlog is
/// full the transcript is not dropped silently: a `voice.intent@1` with route `Failed` and a
/// spoken reply is emitted so the room is told.
async fn run_transcript_loop(rt: &AdapterRuntime<IntentState>) -> SdkResult<()> {
    let subscribe_glob = rt.state().config.subscribe_glob.clone();
    let subscription = rt.subscribe_observer(
        subscribe_glob.as_str(),
        SchemaPattern::Exact(voice_transcript()),
        DeliveryClass::Reliable {
            capacity: TRANSCRIPT_QUEUE_CAPACITY,
        },
    )?;
    let permits = Arc::new(Semaphore::new(MAX_INFLIGHT_TRANSCRIPTS));
    let mut shutdown = rt.shutdown();

    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            maybe_delivery = subscription.recv() => {
                let Some(delivery) = maybe_delivery else {
                    break;
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    tracing::warn!(
                        in_flight = MAX_INFLIGHT_TRANSCRIPTS,
                        "voice intent backlog is full; refusing one transcript"
                    );
                    emit_backlog_refusal(rt, &delivery.event);
                    if let Some(ack) = delivery.ack {
                        ack.ack();
                    }
                    continue;
                };
                let task_rt = rt.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut task_shutdown = task_rt.shutdown();
                    if *task_shutdown.borrow() {
                        tracing::debug!("voice intent task not started: adapter is stopping");
                        return;
                    }
                    // The adapter's shutdown channel only ever changes once, to `true`, so one
                    // race is enough: if it fires, the transcript is abandoned mid-flight and the
                    // bus's own request guards clean up whatever was in progress.
                    tokio::select! {
                        changed = task_shutdown.changed() => {
                            let _ = changed;
                            tracing::debug!("voice intent task abandoned: adapter is stopping");
                        }
                        _ = process_transcript(&task_rt, delivery) => {}
                    }
                });
            }
        }
    }
    Ok(())
}

/// Tells the room that a transcript was refused because the in-flight backlog is full.
///
/// Nothing is emitted when the payload is not a valid transcript: there is then no wake id or
/// speaker claim to report, and inventing one would be worse than silence.
fn emit_backlog_refusal(rt: &AdapterRuntime<IntentState>, event: &Event) {
    let Ok(transcript) = serde_json::from_value::<VoiceTranscript>(event.payload.clone()) else {
        return;
    };
    if transcript.validate().is_err() {
        return;
    }
    let speaker = trusted_speaker(&rt.state().config, event, &transcript);
    emit_intent(
        rt,
        IntentEmission {
            parent: event,
            wake_id: transcript.wake_id,
            satellite_path: transcript.satellite_path.clone(),
            route: IntentRoute::Failed,
            action: None,
            target_path: None,
            reason: Some(REASON_BACKLOG_FULL.to_string()),
            reply_text: Some(REPLY_BUSY.to_string()),
            speaker,
            match_micros: 0,
            started: Instant::now(),
        },
    );
}

/// Handles one delivered transcript and acknowledges it exactly once, whatever the outcome.
async fn process_transcript(rt: &AdapterRuntime<IntentState>, delivery: Delivery) {
    let event = delivery.event;
    let ack = delivery.ack;
    handle_turn(rt, &event, Instant::now()).await;
    if let Some(ack) = ack {
        ack.ack();
    }
}

/// Decides and acts on one transcript event. Never emits for a transcript that fails to parse or
/// validate.
async fn handle_turn(rt: &AdapterRuntime<IntentState>, event: &Event, started: Instant) {
    let transcript: VoiceTranscript = match serde_json::from_value(event.payload.clone()) {
        Ok(value) => value,
        Err(_) => {
            tracing::warn!("Voice control heard something the hub could not read");
            return;
        }
    };
    if transcript.validate().is_err() {
        tracing::warn!("voice transcript failed validation");
        return;
    }

    // An utterance the grammar cannot even normalise or tokenise (over `MAX_UTTERANCE_CHARS`
    // characters, or over `MAX_TOKENS` words) is not a reason to go silent: a valid transcript may
    // hold 4000 characters, so it is treated as "no local match" and the turn continues, either to
    // the agent fallback with the text capped at `MAX_UTTERANCE_CHARS`, or to a spoken NoMatch.
    let match_started = Instant::now();
    let matched = match rt.state().matcher.match_utterance(transcript.text.as_str()) {
        Ok(value) => value,
        Err(_) => {
            tracing::warn!("the offline matcher could not read a transcript; treating it as no match");
            None
        }
    };
    let match_micros = micros_since(match_started);
    let speaker = trusted_speaker(&rt.state().config, event, &transcript);
    let turn = Turn {
        rt,
        parent: event,
        transcript: &transcript,
        speaker,
        started,
        match_micros,
    };

    let views = match cached_registry_view(rt) {
        Ok(value) => value,
        Err(_) => {
            tracing::warn!("Voice control could not check what devices accept; doing nothing to be safe");
            emit_intent(
                rt,
                IntentEmission {
                    reason: Some(REASON_REGISTRY_UNAVAILABLE.to_string()),
                    reply_text: Some(REPLY_FAILED.to_string()),
                    ..turn.emission(IntentRoute::Failed)
                },
            );
            return;
        }
    };

    match matched {
        Some(local) => handle_matched(&turn, &views, &local).await,
        None => match rt.state().config.agent_fallback.clone() {
            Some(fallback) => handle_fallback(&turn, &views, &fallback).await,
            None => emit_intent(
                rt,
                IntentEmission {
                    reply_text: Some(REPLY_NO_MATCH.to_string()),
                    ..turn.emission(IntentRoute::NoMatch)
                },
            ),
        },
    }
}

/// The offline matcher understood the utterance: guard it, then act.
async fn handle_matched(turn: &Turn<'_>, views: &RegistryView, local: &LocalIntent) {
    let config = &turn.rt.state().config;
    let Some(view) = views.find(local.target_path.as_str()) else {
        tracing::warn!("the matcher named a target that is not configured");
        emit_intent(
            turn.rt,
            IntentEmission {
                reason: Some(REASON_TARGET_NOT_CONFIGURED.to_string()),
                reply_text: Some(REPLY_FAILED.to_string()),
                ..turn.emission(IntentRoute::Failed)
            },
        );
        return;
    };

    let action = local.action.clone();
    let speaker = turn.speaker.clone();
    let guard_speaker = speaker_for_guard(&speaker, false);

    match decide(config, &guard_speaker, view.safety, &action, false) {
        GuardDecision::Blocked { reason } => emit_intent(
            turn.rt,
            IntentEmission {
                action: Some(action),
                target_path: Some(view.target.path.clone()),
                reason: Some(reason),
                reply_text: Some(REPLY_BLOCKED.to_string()),
                ..turn.emission(IntentRoute::Blocked)
            },
        ),
        GuardDecision::Ask | GuardDecision::Allow => {
            if view.safety != SafetyClass::Critical {
                let outcome =
                    submit_target_request(turn, view, view.thing_id, &action, false).await;
                emit_submission(
                    turn,
                    view,
                    &action,
                    &guard_speaker,
                    outcome,
                    IntentRoute::LocalFast,
                );
                return;
            }
            // A Critical target: never submit unless the bus decision is provably `Ask`, and never
            // unless the operator has pinned this adapter's read access to the target's ThingId.
            match prove_ask(turn.rt, view) {
                AskProof::Proven(thing_id) => {
                    if !has_pinned_answer_grant(turn.rt, view, thing_id) {
                        emit_intent(
                            turn.rt,
                            IntentEmission {
                                action: Some(action),
                                target_path: Some(view.target.path.clone()),
                                reason: Some(REASON_CRITICAL_ANSWER_GRANT_UNPINNED.to_string()),
                                reply_text: Some(REPLY_READ_ACCESS.to_string()),
                                ..turn.emission(IntentRoute::Blocked)
                            },
                        );
                        return;
                    }
                    let outcome =
                        submit_target_request(turn, view, Some(thing_id), &action, false).await;
                    emit_submission(
                        turn,
                        view,
                        &action,
                        &guard_speaker,
                        outcome,
                        IntentRoute::Completed,
                    );
                }
                AskProof::Unavailable => emit_intent(
                    turn.rt,
                    IntentEmission {
                        action: Some(action),
                        target_path: Some(view.target.path.clone()),
                        reason: Some(REASON_CRITICAL_ASK_UNAVAILABLE.to_string()),
                        reply_text: Some(REPLY_BLOCKED.to_string()),
                        ..turn.emission(IntentRoute::Blocked)
                    },
                ),
            }
        }
    }
}

/// The offline matcher found nothing and an agent fallback is configured.
async fn handle_fallback(turn: &Turn<'_>, views: &RegistryView, fallback: &AgentFallbackConfig) {
    // Announce that an agent is being consulted before anything is sent to it.
    emit_intent(turn.rt, turn.emission(IntentRoute::AgentFallback));

    let speaker = turn.speaker.clone();
    let verified = speaker.is_verified();
    let allowed_targets: Vec<AgentTargetHint> = views
        .targets
        .iter()
        .filter(|view| view.safety == SafetyClass::Standard || verified)
        .map(|view| AgentTargetHint {
            path: view.target.path.clone(),
            aliases: view.target.aliases.clone(),
            kind: clone_kind(&view.target.kind),
            safety: view.safety,
        })
        .collect();

    let agent_request = AgentFallbackRequest {
        wake_id: turn.transcript.wake_id,
        text: cap_chars(turn.transcript.text.as_str(), MAX_UTTERANCE_CHARS),
        speaker: speaker.clone(),
        allowed_targets: allowed_targets.clone(),
    };

    let Some(thing_id) = views.fallback_thing_id else {
        tracing::warn!("The assistant that answers other voice questions is not set up in the hub");
        emit_agent_failure(turn, &speaker);
        return;
    };
    let Ok(path) = Path::new(fallback.path.as_str()) else {
        emit_agent_failure(turn, &speaker);
        return;
    };
    let payload = match serde_json::to_value(&agent_request) {
        Ok(value) => value,
        Err(_) => {
            tracing::warn!("could not serialise the agent fallback request");
            emit_agent_failure(turn, &speaker);
            return;
        }
    };

    let deadline_ms = fallback.deadline_ms.clamp(1, MAX_AGENT_DEADLINE_MS);
    let origin = turn.rt.ctx().manifest().principal_kind.origin();
    let request = Event::request(
        thing_id,
        path,
        fallback.request_schema.clone(),
        payload,
        deadline_ms,
        turn.rt.principal().clone(),
        origin,
    )
    .with_causality(Causality::caused_by_event(turn.parent));

    let SubmitOutcome::Answered(response_payload) = await_request(turn.rt, request, deadline_ms).await
    else {
        emit_agent_failure(turn, &speaker);
        return;
    };

    let encoded_len = serde_json::to_vec(&response_payload)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX);
    if encoded_len > MAX_AGENT_RESPONSE_BYTES {
        tracing::warn!(
            bytes = encoded_len,
            limit = MAX_AGENT_RESPONSE_BYTES,
            "agent fallback response is too large; refusing to parse it"
        );
        emit_agent_failure(turn, &speaker);
        return;
    }

    // The deserialiser error is deliberately not logged: it can quote the agent's reply text.
    let response: AgentFallbackResponse = match serde_json::from_value(response_payload) {
        Ok(value) => value,
        Err(_) => {
            tracing::warn!("agent fallback response is malformed");
            emit_agent_failure(turn, &speaker);
            return;
        }
    };

    match (response.action, response.target_path) {
        (Some(action), Some(target_path)) => {
            handle_agent_action(turn, views, &allowed_targets, &action, target_path.as_str()).await;
        }
        (Some(_), None) => emit_intent(
            turn.rt,
            IntentEmission {
                reason: Some(REASON_AGENT_ACTION_WITHOUT_TARGET.to_string()),
                reply_text: Some(REPLY_BLOCKED.to_string()),
                ..turn.emission(IntentRoute::Blocked)
            },
        ),
        (None, _) => match response.reply_text {
            Some(reply) => emit_intent(
                turn.rt,
                IntentEmission {
                    reply_text: Some(cap_chars(
                        &strip_control(&reply),
                        MAX_AGENT_REPLY_CHARS,
                    )),
                    ..turn.emission(IntentRoute::Answered)
                },
            ),
            None => emit_agent_failure(turn, &speaker),
        },
    }
}

/// An action proposed by the agent fallback: check the action, the path, the allowlist and the
/// target kind, then re-guard it as unverified and submit or refuse.
///
/// The action is validated **first**, before anything is emitted about it: an unvalidated
/// LLM-supplied action must never reach a `voice.intent@1` payload, so an invalid one is reported
/// with `action: None`. A target whose effective class is Critical is refused outright with
/// [`REASON_AGENT_ACTION_ON_CRITICAL`]: an LLM cannot ask a human to approve on its behalf, so no
/// approval prompt is opened and nothing is submitted.
async fn handle_agent_action(
    turn: &Turn<'_>,
    views: &RegistryView,
    allowed_targets: &[AgentTargetHint],
    action: &IntentAction,
    target_path: &str,
) {
    let config = &turn.rt.state().config;
    let speaker = turn.speaker.clone();
    let guard_speaker = speaker_for_guard(&speaker, true);

    // The action is LLM-controlled free text: validate it before it is echoed anywhere, and report
    // an invalid one without it.
    if action.validate().is_err() {
        tracing::warn!("the agent fallback proposed a malformed action");
        emit_intent(
            turn.rt,
            IntentEmission {
                action: None,
                target_path: None,
                reason: Some(REASON_AGENT_UNAVAILABLE.to_string()),
                reply_text: Some(REPLY_FAILED.to_string()),
                speaker: guard_speaker,
                ..turn.emission(IntentRoute::Failed)
            },
        );
        return;
    }

    // The proposed path is LLM-controlled: bound it and validate it before anything is done with
    // it, and never log the value itself.
    if target_path.chars().count() > MAX_PATH_CHARS || Path::new(target_path).is_err() {
        tracing::warn!("the agent fallback named a target path that was rejected");
        emit_intent(
            turn.rt,
            IntentEmission {
                action: Some(action.clone()),
                target_path: None,
                reason: Some(REASON_AGENT_TARGET_PATH_INVALID.to_string()),
                reply_text: Some(REPLY_BLOCKED.to_string()),
                speaker: guard_speaker,
                ..turn.emission(IntentRoute::Blocked)
            },
        );
        return;
    }

    // Only a target that was actually listed in the request may be resolved: a Critical target
    // that was withheld from an unverified speaker must not be reachable through the answer.
    let listed = allowed_targets
        .iter()
        .any(|hint| hint.path == target_path);
    let Some(view) = views.find(target_path).filter(|_| listed) else {
        tracing::warn!("the agent fallback named a target that is not served here");
        emit_intent(
            turn.rt,
            IntentEmission {
                action: Some(action.clone()),
                target_path: None,
                reason: Some(REASON_AGENT_TARGET_NOT_ALLOWED.to_string()),
                reply_text: Some(REPLY_BLOCKED.to_string()),
                speaker: guard_speaker,
                ..turn.emission(IntentRoute::Blocked)
            },
        );
        return;
    };

    // The kind restrictions the offline matcher enforces apply here too, before the guard: a
    // read-only State target must never receive an actuation, and a lock must never receive a
    // cover command, however the action was proposed.
    if !action_allowed_for_kind(action, view.target.kind) {
        tracing::warn!("the agent fallback proposed an action the target kind does not accept");
        emit_intent(
            turn.rt,
            IntentEmission {
                action: Some(action.clone()),
                target_path: Some(view.target.path.clone()),
                reason: Some(REASON_AGENT_ACTION_KIND_NOT_ALLOWED.to_string()),
                reply_text: Some(REPLY_BLOCKED.to_string()),
                speaker: guard_speaker,
                ..turn.emission(IntentRoute::Blocked)
            },
        );
        return;
    }

    // An LLM can never vouch for a speaker and can never ask a human to approve on its behalf, so
    // an effective-Critical target is refused here whatever the guard says: no `Ask` proof is
    // attempted and no approval prompt is opened.
    if view.safety == SafetyClass::Critical {
        tracing::warn!("refusing an LLM-proposed request against a Critical target");
        emit_intent(
            turn.rt,
            IntentEmission {
                action: Some(action.clone()),
                target_path: Some(view.target.path.clone()),
                reason: Some(REASON_AGENT_ACTION_ON_CRITICAL.to_string()),
                reply_text: Some(REPLY_BLOCKED.to_string()),
                speaker: guard_speaker,
                ..turn.emission(IntentRoute::Blocked)
            },
        );
        return;
    }

    match decide(config, &guard_speaker, view.safety, action, true) {
        GuardDecision::Allow => {
            let outcome = submit_target_request(turn, view, view.thing_id, action, true).await;
            emit_submission(
                turn,
                view,
                action,
                &guard_speaker,
                outcome,
                IntentRoute::Completed,
            );
        }
        // The only way to reach `Ask` here is a Critical target, which the refusal above already
        // excluded; this arm keeps the match total and refuses rather than opening a prompt.
        GuardDecision::Ask => emit_intent(
            turn.rt,
            IntentEmission {
                action: Some(action.clone()),
                target_path: Some(view.target.path.clone()),
                reason: Some(REASON_AGENT_ACTION_NEEDS_APPROVAL.to_string()),
                reply_text: Some(REPLY_BLOCKED.to_string()),
                speaker: guard_speaker,
                ..turn.emission(IntentRoute::Blocked)
            },
        ),
        GuardDecision::Blocked { reason } => emit_intent(
            turn.rt,
            IntentEmission {
                action: Some(action.clone()),
                target_path: Some(view.target.path.clone()),
                reason: Some(reason),
                reply_text: Some(REPLY_BLOCKED.to_string()),
                speaker: guard_speaker,
                ..turn.emission(IntentRoute::Blocked)
            },
        ),
    }
}

/// Emits the failure intent for an agent fallback that could not be used.
fn emit_agent_failure(turn: &Turn<'_>, speaker: &SpeakerClaim) {
    emit_intent(
        turn.rt,
        IntentEmission {
            reason: Some(REASON_AGENT_UNAVAILABLE.to_string()),
            reply_text: Some(REPLY_FAILED.to_string()),
            speaker: speaker.clone(),
            ..turn.emission(IntentRoute::Failed)
        },
    );
}

/// The speaker claim the guard sees: an LLM-derived decision can never be verified.
fn speaker_for_guard(speaker: &SpeakerClaim, llm_derived: bool) -> SpeakerClaim {
    if llm_derived {
        effective_speaker(speaker, true)
    } else {
        speaker.clone()
    }
}

/// Runs the voice guard, plus the local rule that an unverified speaker may not query a Critical
/// target when [`IntentConfig::allow_unverified_queries`] is `false`.
fn decide(
    config: &IntentConfig,
    speaker: &SpeakerClaim,
    safety: SafetyClass,
    action: &IntentAction,
    llm_derived: bool,
) -> GuardDecision {
    let actuation = is_actuation(action);
    let decision = evaluate(
        &GuardInput {
            speaker: speaker.clone(),
            target_safety: safety,
            is_actuation: actuation,
            llm_derived,
        },
        config.critical_policy,
    );
    if !config.allow_unverified_queries
        && !speaker.is_verified()
        && safety == SafetyClass::Critical
        && !actuation
    {
        return GuardDecision::Blocked {
            reason: REASON_CRITICAL_QUERY_UNVERIFIED.to_string(),
        };
    }
    decision
}

/// Submits one actuation or query request to the target's owner.
///
/// `thing_id` is the identity the request is bound to; the caller passes the freshly resolved id
/// when it has just proven `Ask`, and the cached registry view's id otherwise. The bus rejects a
/// request whose `thing_id` no longer matches the path, so a stale cached id can only ever turn
/// into a failure, never into a request aimed at the wrong thing.
async fn submit_target_request(
    turn: &Turn<'_>,
    view: &TargetView,
    thing_id: Option<ThingId>,
    action: &IntentAction,
    llm_derived: bool,
) -> SubmitOutcome {
    let Some(thing_id) = thing_id else {
        tracing::warn!("The device a voice command named is not in the hub; nothing was asked");
        return SubmitOutcome::Failed;
    };
    let Ok(path) = Path::new(view.target.path.as_str()) else {
        return SubmitOutcome::Failed;
    };

    let actuation = VoiceActuation {
        wake_id: turn.transcript.wake_id,
        action: action.clone(),
    };
    if actuation.validate().is_err() {
        tracing::warn!("refusing to submit an invalid voice actuation");
        return SubmitOutcome::Failed;
    }
    let payload = match serde_json::to_value(&actuation) {
        Ok(value) => value,
        Err(_) => {
            tracing::warn!("could not serialise a voice actuation");
            return SubmitOutcome::Failed;
        }
    };

    let origin = if llm_derived {
        Origin::LlmDerived
    } else {
        turn.rt.ctx().manifest().principal_kind.origin()
    };
    let deadline_ms = turn.rt.state().config.request_deadline_ms;
    let request = Event::request(
        thing_id,
        path,
        view.target.request_schema.clone(),
        payload,
        deadline_ms,
        turn.rt.principal().clone(),
        origin,
    )
    .with_causality(Causality::caused_by_event(turn.parent));

    if view.safety == SafetyClass::Critical {
        // A configured Ask can still be refused, for example when the
        // transcript carries external taint. Do not promise a prompt then.
        if !turn.rt.ctx().would_ask(request.clone(), false) {
            return SubmitOutcome::Denied;
        }
        emit_intent(
            turn.rt,
            IntentEmission {
                action: Some(action.clone()),
                target_path: Some(view.target.path.clone()),
                reply_text: Some(REPLY_ASK.to_string()),
                ..turn.emission(IntentRoute::AskRequired)
            },
        );
    }
    await_request(turn.rt, request, deadline_ms).await
}

/// Awaits one request, keeping a denial, an unknown outcome and a failure apart.
///
/// A `timeout` — whether the bus's own rejection or this adapter's outer wait — means the
/// outcome is **unknown** (Invariant 6), never "it failed". A correlated `adapter.error@1`
/// response is a handler error, so it is a failure. The error value is never logged: a core error
/// can name the target path.
async fn await_request(
    rt: &AdapterRuntime<IntentState>,
    request: Event,
    deadline_ms: u64,
) -> SubmitOutcome {
    let wait = Duration::from_millis(deadline_ms.saturating_add(REQUEST_TIMEOUT_SLACK_MS));
    match tokio::time::timeout(wait, rt.ctx().request(request)).await {
        Ok(Ok(response)) => match response.kind {
            EventKind::Response { .. } => {
                if response.schema == sdk_schemas::adapter_error() {
                    SubmitOutcome::Failed
                } else {
                    SubmitOutcome::Answered(response.payload)
                }
            }
            EventKind::Rejection { ref reason, .. } => outcome_for_rejection(reason),
            EventKind::Fact | EventKind::Request { .. } => SubmitOutcome::Failed,
        },
        Ok(Err(_)) => {
            tracing::warn!("a voice request could not be submitted");
            SubmitOutcome::Failed
        }
        Err(_) => {
            tracing::warn!(deadline_ms, "a voice request exceeded its deadline");
            SubmitOutcome::Unknown
        }
    }
}

/// Emits the intent that reports the outcome of a submitted request.
fn emit_submission(
    turn: &Turn<'_>,
    view: &TargetView,
    action: &IntentAction,
    speaker: &SpeakerClaim,
    outcome: SubmitOutcome,
    success_route: IntentRoute,
) {
    let (route, reply_text) = match outcome {
        SubmitOutcome::Answered(payload) => match reply_for(action, view, &payload) {
            Answered::Confirmed(reply) => (success_route, reply),
            Answered::Unconfirmed => (IntentRoute::Unknown, REPLY_UNKNOWN.to_string()),
        },
        SubmitOutcome::Denied => (IntentRoute::Denied, REPLY_DENIED.to_string()),
        SubmitOutcome::Unknown => (IntentRoute::Unknown, REPLY_UNKNOWN.to_string()),
        SubmitOutcome::Failed => (IntentRoute::Failed, REPLY_FAILED.to_string()),
    };
    emit_intent(
        turn.rt,
        IntentEmission {
            action: Some(action.clone()),
            target_path: Some(view.target.path.clone()),
            reply_text: Some(reply_text),
            speaker: speaker.clone(),
            ..turn.emission(route)
        },
    );
}

/// What an owner's answer lets this adapter say out loud.
enum Answered {
    /// The answer reports the outcome, so it can be spoken.
    Confirmed(String),
    /// The answer does not say whether the action happened.
    Unconfirmed,
}

/// Reads an owner's answer: a spoken answer for a query, a completion for an actuation.
fn reply_for(action: &IntentAction, view: &TargetView, payload: &Value) -> Answered {
    if matches!(action, IntentAction::Query { .. }) {
        let alias = view
            .target
            .aliases
            .first()
            .map(String::as_str)
            .unwrap_or(view.target.path.as_str());
        return Answered::Confirmed(answer_from_response(action, alias, payload));
    }
    if payload_reports_completion(payload) {
        Answered::Confirmed(REPLY_DONE.to_string())
    } else {
        Answered::Unconfirmed
    }
}

/// Returns `true` only when `payload` positively reports that the action happened.
///
/// Accepted: a boolean field named `ok`, `completed` or `accepted` that is `true`. Anything else
/// — a missing field, a string, a number, `false` — is not a completion report, so this adapter
/// says it could not confirm rather than "Done.".
fn payload_reports_completion(payload: &Value) -> bool {
    ["ok", "completed", "accepted"]
        .iter()
        .any(|key| payload.get(*key) == Some(&Value::Bool(true)))
}

/// Clones a [`TargetKind`] out of a shared reference without assuming it is `Copy`.
fn clone_kind(kind: &TargetKind) -> TargetKind {
    *kind
}

/// Normalises one spoken alias: trimmed and lowercased, so the alias table and the utterance
/// grammar share one alphabet.
fn normalize_alias(alias: &str) -> String {
    alias.trim().to_lowercase()
}

/// Validates one spoken alias against the length cap and the ASCII allowlist.
fn validate_alias(alias: &str) -> VoiceResult<()> {
    if alias.trim().is_empty() {
        return Err(VoiceError::InvalidConfig(
            "a spoken alias must not be empty".to_string(),
        ));
    }
    if alias.chars().count() > MAX_LABEL_LEN {
        return Err(VoiceError::InvalidConfig(format!(
            "a spoken alias may be at most {MAX_LABEL_LEN} characters"
        )));
    }
    let allowed = alias.chars().all(|c| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, ' ' | '-' | '_' | '.' | '\'')
    });
    if !allowed {
        return Err(VoiceError::InvalidConfig(format!(
            "spoken alias '{alias}' must be lowercase ASCII letters, digits, spaces, '-', '_', '.' or '\\''"
        )));
    }
    Ok(())
}

/// Validates a configured path string.
fn validate_path_string(field: &str, value: &str) -> VoiceResult<()> {
    if value.chars().count() > MAX_PATH_CHARS {
        return Err(VoiceError::InvalidConfig(format!(
            "{field} exceeds {MAX_PATH_CHARS} characters"
        )));
    }
    Path::new(value).map_err(VoiceError::Core)?;
    Ok(())
}

/// Validates a configured glob string.
fn validate_glob_string(field: &str, value: &str) -> VoiceResult<()> {
    if value.chars().count() > MAX_PATH_CHARS {
        return Err(VoiceError::InvalidConfig(format!(
            "{field} exceeds {MAX_PATH_CHARS} characters"
        )));
    }
    PathGlob::new(value).map_err(VoiceError::Core)?;
    Ok(())
}

/// Microseconds elapsed since `started`, saturating instead of truncating.
fn micros_since(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

/// At most `max_chars` characters of `input`.
fn cap_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    input.chars().take(max_chars).collect()
}

/// `input` with every control character removed.
fn strip_control(input: &str) -> String {
    input.chars().filter(|c| !c.is_control()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn schema(name: &str) -> SchemaName {
        SchemaName::parse(name).expect("test schema name is valid")
    }

    fn target(path: &str) -> IntentTarget {
        IntentTarget::new(
            path,
            TargetKind::Switch,
            vec!["kitchen light".to_string()],
            schema("switch.request@1"),
            SafetyClass::Standard,
        )
        .expect("test target is valid")
    }

    fn config(targets: Vec<IntentTarget>) -> VoiceResult<IntentConfig> {
        IntentConfig::new(
            "/home/rooms/kitchen/voice_intent",
            "/home/**",
            "/home/**",
            targets,
        )
    }

    fn query() -> IntentAction {
        IntentAction::Query {
            question: "is the kitchen light on?".to_string(),
        }
    }

    #[test]
    fn intent_target_normalises_and_validates() {
        let built = IntentTarget::new(
            "/home/rooms/kitchen/lights/ceiling",
            TargetKind::Switch,
            vec!["  Kitchen Light  ".to_string(), "kitchen lights".to_string()],
            schema("switch.request@1"),
            SafetyClass::Standard,
        )
        .expect("target is valid");
        assert_eq!(
            built.aliases,
            vec!["kitchen light".to_string(), "kitchen lights".to_string()]
        );
        built.validate().expect("target validates");

        let projected = built.matcher_target();
        assert_eq!(projected.path, "/home/rooms/kitchen/lights/ceiling");
        assert_eq!(projected.aliases, built.aliases);
        assert!(matches!(projected.kind, TargetKind::Switch));
    }

    #[test]
    fn intent_target_rejects_bad_paths_and_aliases() {
        let root = IntentTarget::new(
            "/",
            TargetKind::Switch,
            vec!["kitchen light".to_string()],
            schema("switch.request@1"),
            SafetyClass::Standard,
        );
        assert!(root.is_err());

        let relative = IntentTarget::new(
            "home/rooms/kitchen",
            TargetKind::Switch,
            vec!["kitchen light".to_string()],
            schema("switch.request@1"),
            SafetyClass::Standard,
        );
        assert!(relative.is_err());

        let control = IntentTarget::new(
            "/home/rooms/kitchen/lights/ceiling",
            TargetKind::Switch,
            vec!["kitchen\u{0007}light".to_string()],
            schema("switch.request@1"),
            SafetyClass::Standard,
        );
        assert!(control.is_err());

        let empty = IntentTarget::new(
            "/home/rooms/kitchen/lights/ceiling",
            TargetKind::Switch,
            vec!["   ".to_string()],
            schema("switch.request@1"),
            SafetyClass::Standard,
        );
        assert!(empty.is_err());

        let long_alias = IntentTarget::new(
            "/home/rooms/kitchen/lights/ceiling",
            TargetKind::Switch,
            vec!["a".repeat(MAX_LABEL_LEN + 1)],
            schema("switch.request@1"),
            SafetyClass::Standard,
        );
        assert!(long_alias.is_err());

        let non_ascii = IntentTarget::new(
            "/home/rooms/kitchen/lights/ceiling",
            TargetKind::Switch,
            vec!["küche".to_string()],
            schema("switch.request@1"),
            SafetyClass::Standard,
        );
        assert!(non_ascii.is_err());

        let too_many = IntentTarget::new(
            "/home/rooms/kitchen/lights/ceiling",
            TargetKind::Switch,
            vec!["alias".to_string(); MAX_ALIASES_PER_TARGET + 1],
            schema("switch.request@1"),
            SafetyClass::Standard,
        );
        assert!(too_many.is_err());

        let long_path = IntentTarget::new(
            format!("/home/{}", "a".repeat(MAX_PATH_CHARS)),
            TargetKind::Switch,
            vec!["kitchen light".to_string()],
            schema("switch.request@1"),
            SafetyClass::Standard,
        );
        assert!(long_path.is_err());
    }

    #[test]
    fn intent_config_defaults_are_fail_closed() {
        let built = config(vec![target("/home/rooms/kitchen/lights/ceiling")])
            .expect("config is valid");
        assert!(matches!(
            built.critical_policy,
            CriticalVoicePolicy::Refuse
        ));
        assert!(built.agent_fallback.is_none());
        assert!(
            !built.allow_unverified_queries,
            "an unverified voice must not read a Critical target by default"
        );
        assert!(
            built.verified_speaker_emitters.is_empty(),
            "no payload claim may authorise a Critical actuation by default"
        );
        assert_eq!(built.request_deadline_ms, DEFAULT_REQUEST_DEADLINE_MS);
        built.validate().expect("config validates");
    }

    #[test]
    fn intent_config_rejects_duplicates_and_oversized_tables() {
        let duplicate = config(vec![
            target("/home/rooms/kitchen/lights/ceiling"),
            target("/home/rooms/kitchen/lights/ceiling"),
        ]);
        assert!(duplicate.is_err());

        let mut many = Vec::new();
        for index in 0..=MAX_INTENT_TARGETS {
            many.push(target(&format!("/home/rooms/kitchen/lights/lamp-{index}")));
        }
        assert!(config(many).is_err());

        let bad_glob = IntentConfig::new(
            "/home/rooms/kitchen/voice_intent",
            "home/**",
            "/home/**",
            vec![target("/home/rooms/kitchen/lights/ceiling")],
        );
        assert!(bad_glob.is_err());

        let bad_prefix = IntentConfig::new(
            "home/rooms/kitchen",
            "/home/**",
            "/home/**",
            vec![target("/home/rooms/kitchen/lights/ceiling")],
        );
        assert!(bad_prefix.is_err());
    }

    #[test]
    fn intent_config_deadline_and_fallback_are_validated() {
        let base = config(vec![target("/home/rooms/kitchen/lights/ceiling")])
            .expect("config is valid");

        assert!(base.clone().with_request_deadline(0).is_err());
        assert!(base
            .clone()
            .with_request_deadline(MAX_REQUEST_DEADLINE_MS + 1)
            .is_err());
        let tuned = base
            .clone()
            .with_request_deadline(1_500)
            .expect("deadline is accepted");
        assert_eq!(tuned.request_deadline_ms, 1_500);

        assert!(base
            .clone()
            .with_unverified_queries(false)
            .with_agent_fallback(AgentFallbackConfig {
                path: "/home/agents/assistant".to_string(),
                request_schema: schema("agent.fallback@1"),
                deadline_ms: MAX_AGENT_DEADLINE_MS + 1,
                allow_transcript_disclosure: true,
            })
            .validate()
            .is_err());
    }

    #[test]
    fn the_agent_fallback_is_refused_without_an_explicit_disclosure_decision() {
        let base = config(vec![target("/home/rooms/kitchen/lights/ceiling")])
            .expect("config is valid");
        let undisclosed = AgentFallbackConfig::new("/home/agents/assistant", schema("agent.fallback@1"))
            .expect("the fallback path and deadline are valid");
        assert!(
            !undisclosed.allow_transcript_disclosure,
            "disclosure must default to false"
        );

        let refused = base
            .clone()
            .with_agent_fallback(undisclosed.clone())
            .validate();
        let err = refused.expect_err("an undisclosed fallback must be refused");
        let message = err.to_string();
        assert!(
            matches!(err, VoiceError::InvalidConfig(_)),
            "the refusal must be a configuration error, got {err:?}"
        );
        assert!(
            message.contains("storable"),
            "the refusal must say the utterances become storable: {message}"
        );

        // The adapter constructor refuses it too.
        let adapter = IntentAdapter::new(base.clone().with_agent_fallback(undisclosed.clone()));
        assert!(adapter.is_err());

        // With the explicit decision it is accepted.
        let accepted = base
            .with_agent_fallback(undisclosed.with_transcript_disclosure(true))
            .validate();
        assert!(accepted.is_ok());
    }

    #[test]
    fn verified_speaker_emitters_are_validated() {
        let base = config(vec![target("/home/rooms/kitchen/lights/ceiling")])
            .expect("config is valid");
        let verifier =
            PrincipalId::new("/adapters/voice-verifier").expect("the principal path is valid");
        let tuned = base
            .clone()
            .with_verified_speaker_emitters(vec![verifier.clone()]);
        assert_eq!(tuned.verified_speaker_emitters, vec![verifier]);
        assert!(tuned.validate().is_ok());

        let root = base.with_verified_speaker_emitters(vec![PrincipalId::root()]);
        assert!(
            root.validate().is_err(),
            "the root principal is not a speaker-verification adapter"
        );
    }

    #[test]
    fn this_crates_own_voice_principals_may_never_be_speaker_verifiers() {
        let base = config(vec![target("/home/rooms/kitchen/lights/ceiling")])
            .expect("config is valid");
        for own in OWN_ADAPTER_PRINCIPALS {
            let principal = PrincipalId::new(own).expect("the principal path is valid");
            assert!(
                is_own_voice_principal(&principal),
                "{own} must be recognised as one of this crate's own adapters"
            );
            let err = base
                .clone()
                .with_verified_speaker_emitters(vec![principal])
                .validate()
                .expect_err("this crate's own adapter must be refused as a speaker verifier");
            assert!(
                matches!(err, VoiceError::InvalidConfig(_)),
                "the refusal must be a configuration error, got {err:?}"
            );
        }

        // Anything mounted beneath one of them inherits the same position in the pipeline.
        let child = PrincipalId::new("/adapters/wrath-adapter-voice-stt/child")
            .expect("the principal path is valid");
        assert!(is_own_voice_principal(&child));
        assert!(base
            .clone()
            .with_verified_speaker_emitters(vec![child])
            .validate()
            .is_err());

        // A neighbouring principal with a similar name is not one of ours.
        let neighbour = PrincipalId::new("/adapters/wrath-adapter-voice-stt-elsewhere")
            .expect("the principal path is valid");
        assert!(!is_own_voice_principal(&neighbour));
        assert!(base
            .with_verified_speaker_emitters(vec![neighbour])
            .validate()
            .is_ok());
    }

    #[test]
    fn the_adapter_principal_is_the_documented_path() {
        assert_eq!(
            adapter_principal().expect("the principal derives").as_str(),
            "/adapters/wrath-adapter-voice-intent"
        );
    }

    #[test]
    fn agent_fallback_config_validates_path_and_deadline() {
        assert!(AgentFallbackConfig::new("/home/agents/assistant", schema("agent.fallback@1")).is_ok());
        assert!(AgentFallbackConfig::new("home/agents/assistant", schema("agent.fallback@1")).is_err());
        assert!(AgentFallbackConfig::new("/", schema("agent.fallback@1")).is_err());
        assert!(AgentFallbackConfig {
            path: "/home/agents/assistant".to_string(),
            request_schema: schema("agent.fallback@1"),
            deadline_ms: 0,
            allow_transcript_disclosure: true,
        }
        .validate()
        .is_err());
    }

    #[test]
    fn answer_from_response_reads_accepted_keys() {
        let action = query();
        assert_eq!(
            answer_from_response(&action, "kitchen light", &json!({ "on": true })),
            "The kitchen light is on."
        );
        assert_eq!(
            answer_from_response(&action, "kitchen light", &json!({ "on": false })),
            "The kitchen light is off."
        );
        assert_eq!(
            answer_from_response(&action, "front door", &json!({ "locked": true })),
            "The front door is locked."
        );
        assert_eq!(
            answer_from_response(&action, "front door", &json!({ "locked": false })),
            "The front door is unlocked."
        );
        assert_eq!(
            answer_from_response(&action, "garage door", &json!({ "state": "open" })),
            "The garage door is open."
        );
        assert_eq!(
            answer_from_response(&action, "garage door", &json!({ "position": 42 })),
            "The garage door is at 42%."
        );
        assert_eq!(
            answer_from_response(&action, "garage door", &json!({ "position": 0 })),
            "The garage door is at 0%."
        );
        assert_eq!(
            answer_from_response(&action, "kitchen light", &json!({})),
            UNKNOWN_ANSWER
        );
    }

    #[test]
    fn answer_from_response_uses_the_documented_key_order() {
        let action = query();
        let payload = json!({ "on": true, "locked": false, "state": "open", "position": 50 });
        assert_eq!(
            answer_from_response(&action, "kitchen light", &payload),
            "The kitchen light is on."
        );
        let payload = json!({ "locked": false, "state": "open", "position": 50 });
        assert_eq!(
            answer_from_response(&action, "front door", &payload),
            "The front door is unlocked."
        );
    }

    #[test]
    fn answer_from_response_is_total_over_adversarial_payloads() {
        let action = query();
        let payloads = vec![
            json!(null),
            json!(true),
            json!(42),
            json!("on"),
            json!([]),
            json!([{ "on": true }]),
            json!({}),
            json!({ "on": null }),
            json!({ "on": "yes" }),
            json!({ "on": 1 }),
            json!({ "on": 0 }),
            json!({ "on": { "nested": true } }),
            json!({ "on": [true] }),
            json!({ "ON": true }),
            json!({ "on ": true }),
            json!({ " on": true }),
            json!({ "locked": "true" }),
            json!({ "locked": { "value": true } }),
            json!({ "state": "" }),
            json!({ "state": "   " }),
            json!({ "state": "OPEN" }),
            json!({ "state": "on\u{0007}" }),
            json!({ "state": "x".repeat(100_000) }),
            json!({ "state": { "a": 1 } }),
            json!({ "state": ["open"] }),
            json!({ "position": -1 }),
            json!({ "position": 101 }),
            json!({ "position": 1e308 }),
            json!({ "position": "50" }),
            json!({ "position": null }),
            json!({ "position": { "value": 50 } }),
            json!({ "on": true, "extra": { "deep": { "deeper": [1, 2, 3] } } }),
        ];
        for payload in payloads {
            let answer = answer_from_response(&action, "kitchen light", &payload);
            assert!(
                answer.chars().count() <= MAX_REPLY_CHARS,
                "answer too long for payload {payload}"
            );
            assert!(
                !answer.chars().any(char::is_control),
                "answer carries a control character for payload {payload}"
            );
            assert!(!answer.is_empty());
        }
    }

    #[test]
    fn answer_from_response_bounds_the_alias_and_strips_control_characters() {
        let action = query();
        let payload = json!({ "on": true });
        let noisy = answer_from_response(&action, "kitchen\u{0007}light", &payload);
        assert_eq!(noisy, "The kitchenlight is on.");

        let huge = answer_from_response(&action, &"a".repeat(50_000), &payload);
        assert!(huge.chars().count() <= MAX_REPLY_CHARS);

        let blank = answer_from_response(&action, "   ", &payload);
        assert_eq!(blank, "The that is on.");
    }

    #[test]
    fn answer_from_response_confirms_a_non_query_action_only_when_it_reports_completion() {
        let action = IntentAction::Switch { on: true };
        assert_eq!(
            answer_from_response(&action, "kitchen light", &json!({ "ok": true })),
            REPLY_DONE
        );
        assert_eq!(
            answer_from_response(&action, "kitchen light", &json!({ "completed": true })),
            REPLY_DONE
        );
        assert_eq!(
            answer_from_response(&action, "kitchen light", &json!({ "accepted": true })),
            REPLY_DONE
        );
        // An answer that does not report completion is not a confirmation.
        assert_eq!(
            answer_from_response(&action, "kitchen light", &json!({ "on": false })),
            REPLY_UNKNOWN
        );
        assert_eq!(
            answer_from_response(&action, "kitchen light", &json!({ "ok": false })),
            REPLY_UNKNOWN
        );
        assert_eq!(
            answer_from_response(&action, "kitchen light", &json!({ "ok": "true" })),
            REPLY_UNKNOWN
        );
        assert_eq!(
            answer_from_response(&action, "kitchen light", &json!({})),
            REPLY_UNKNOWN
        );
    }

    #[test]
    fn payload_reports_completion_accepts_only_a_true_boolean() {
        assert!(payload_reports_completion(&json!({ "ok": true })));
        assert!(payload_reports_completion(&json!({ "completed": true })));
        assert!(payload_reports_completion(&json!({ "accepted": true })));
        assert!(!payload_reports_completion(&json!({ "ok": false })));
        assert!(!payload_reports_completion(&json!({ "ok": 1 })));
        assert!(!payload_reports_completion(&json!({ "ok": "true" })));
        assert!(!payload_reports_completion(&json!({ "ok": null })));
        assert!(!payload_reports_completion(&json!({ "OK": true })));
        assert!(!payload_reports_completion(&json!({})));
        assert!(!payload_reports_completion(&json!(null)));
        assert!(!payload_reports_completion(&json!([{ "ok": true }])));
    }

    #[test]
    fn a_bus_rejection_keeps_denied_unknown_and_failed_apart() {
        assert!(matches!(
            outcome_for_rejection(&RejectionReason::Denied {
                detail: "no grant".to_string()
            }),
            SubmitOutcome::Denied
        ));
        for reason in [
            RejectionReason::Timeout,
            RejectionReason::NoRoute,
            RejectionReason::RateLimited {
                retry_after_ms: 500
            },
        ] {
            assert!(
                matches!(outcome_for_rejection(&reason), SubmitOutcome::Unknown),
                "{reason:?} means the outcome is unknown"
            );
        }
        assert!(matches!(
            outcome_for_rejection(&RejectionReason::LoopDetected {
                detail: "hop budget".to_string()
            }),
            SubmitOutcome::Failed
        ));
    }

    #[test]
    fn agent_fallback_request_round_trips() {
        let request = AgentFallbackRequest {
            wake_id: Uuid::now_v7(),
            text: "turn on the kitchen light".to_string(),
            speaker: SpeakerClaim::unverified(),
            allowed_targets: vec![AgentTargetHint {
                path: "/home/rooms/kitchen/lights/ceiling".to_string(),
                aliases: vec!["kitchen light".to_string()],
                kind: TargetKind::Switch,
                safety: SafetyClass::Standard,
            }],
        };
        let encoded = serde_json::to_value(&request).expect("request serialises");
        let decoded: AgentFallbackRequest =
            serde_json::from_value(encoded).expect("request deserialises");
        assert_eq!(request, decoded);
    }

    #[test]
    fn agent_fallback_response_round_trips_and_rejects_unknown_fields() {
        let response = AgentFallbackResponse {
            reply_text: Some("the kitchen light is on".to_string()),
            action: Some(IntentAction::Switch { on: true }),
            target_path: Some("/home/rooms/kitchen/lights/ceiling".to_string()),
        };
        let encoded = serde_json::to_value(&response).expect("response serialises");
        let decoded: AgentFallbackResponse =
            serde_json::from_value(encoded).expect("response deserialises");
        assert_eq!(response, decoded);

        let empty = AgentFallbackResponse {
            reply_text: None,
            action: None,
            target_path: None,
        };
        let encoded = serde_json::to_value(&empty).expect("empty response serialises");
        let decoded: AgentFallbackResponse =
            serde_json::from_value(encoded).expect("empty response deserialises");
        assert_eq!(empty, decoded);

        let surprise = json!({ "reply_text": "hello", "surprise": 1 });
        assert!(serde_json::from_value::<AgentFallbackResponse>(surprise).is_err());

        let wrong_type = json!({ "reply_text": 7 });
        assert!(serde_json::from_value::<AgentFallbackResponse>(wrong_type).is_err());
    }

    #[test]
    fn helpers_are_bounded() {
        assert_eq!(cap_chars("abcdef", 3), "abc".to_string());
        assert_eq!(cap_chars("abc", 10), "abc".to_string());
        assert_eq!(strip_control("a\u{0007}b"), "ab".to_string());
        assert_eq!(normalize_alias("  Kitchen Light "), "kitchen light".to_string());
        assert!(micros_since(Instant::now()) < 1_000_000_000);
    }
}
