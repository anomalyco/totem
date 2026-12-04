//! Stage 4 of the voice pipeline: text-to-speech, spoken back to the waking satellite.
//!
//! # What this module does
//!
//! [`TtsAdapter`] observes `voice.intent@1` Facts (Stage 3, see [`crate::intent`]) and, when an
//! intent carries a `reply_text`, synthesizes it with a pluggable [`TtsBackend`] and emits one
//! `voice.reply@1` Fact on its **own** Thing, mounted at [`TtsConfig::owned_prefix`]. It is a
//! pure observer plus emitter, so it can be removed without breaking the rest of the pipeline
//! (RULES.md rule 2).
//!
//! # Why the reply is emitted on this adapter's own Thing
//!
//! Invariant 1 (the owner-fact rule) allows a `Fact` only from the owner of the Thing it lands on,
//! so a reply is never written onto the satellite's Thing. The reply is instead emitted on this
//! adapter's own Thing, causally derived from the intent, and names the satellite that must speak
//! in [`crate::schemas::VoiceReply::satellite_path`], copied from
//! [`crate::schemas::VoiceIntent::satellite_path`]. A satellite that wakes in the kitchen must be
//! the speaker that answers, so the reply goes back to whoever asked instead of being broadcast to
//! every satellite in the house — and a satellite only records a reply addressed to itself.
//! Causality is never dropped: [`totem_adapter_sdk::totem_core::Event::derived_from`] inherits the intent's trace
//! id, `caused_by` link, hop budget and monotonic provenance (Invariants 2 and 9), so a reply
//! derived from an untrusted or LLM-mediated intent stays tainted.
//!
//! # Audio never travels on the bus (Invariant 10)
//!
//! Synthesized audio stays in process. The emitted `voice.reply@1` payload carries only an
//! [`crate::schemas::AudioStreamHandle`] — an opaque handle id, never a usable token or URL — and
//! the bytes live in the same bounded, single-use, TTL-expiring
//! [`crate::satellite::AudioClipStore`] the wake audio uses. A stored event is therefore not a
//! key, and revoking a grant cannot leak a recording that was never on the bus.
//!
//! # Nothing is persisted
//!
//! `voice.reply@1` is registered `ephemeral` (see [`crate::schemas::voice_reply_schema`]), so
//! `totem-core` refuses to deliver it to `SubscriberClass::Storage` and `SubscriberClass::Agent`
//! principals even when they hold a `Receive /**` grant (Invariant 11). A spoken answer is a
//! live-only event; it is never written to disk and never handed to an LLM.
//!
//! # A failed synthesis emits nothing
//!
//! If the backend errors, times out, or returns audio that fails validation, this adapter warns
//! and emits **no** reply event. It never emits a reply claiming success for words nobody
//! heard: silence is a truthful outcome, a false confirmation is not. Nothing is emitted for an
//! intent with no `reply_text` either — there is simply nothing to say.
//!
//! # Untrusted input
//!
//! The reply text arrives from another adapter over the bus, so it is treated as untrusted: it is
//! length-capped and sanitized through [`crate::schemas::sanitize_text`] before it reaches a
//! backend, and the reply payload is re-validated before it is emitted. A backend's own output
//! (audio bytes, `kind`, sample rate, channels) is validated against hard caps before it is
//! stored, so a hostile or broken speech server cannot exhaust memory or smuggle an unsupported
//! format onto a satellite.
//!
//! # Wire contract
//!
//! [`PiperHttpBackend`] speaks Totem's own small JSON contract for a locally hosted speech
//! server: `POST` the configured endpoint with `{"text": "<string>", "voice": <optional
//! string>}` and expect `{"audio_base64": "<string>", "kind": "<string>", "sample_rate_hz":
//! <u32>, "channels": <u8>}`. Compatibility with any vendor API is **not** claimed: the name
//! refers to the open-source Piper text-to-speech project
//! ([rhasspy/piper](https://github.com/rhasspy/piper)) only to say which kind of local engine
//! this backend is meant to sit in front of, and a server that speaks a different contract needs
//! its own backend. The body is JSON as defined by
//! [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259) and the method semantics are those of
//! [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110); the audio field is standard base64 as
//! defined by [RFC 4648 section 4](https://www.rfc-editor.org/rfc/rfc4648#section-4).
//!
//! # Invariants upheld
//!
//! - Invariant 10: audio bytes stay off the bus; only a handle id travels.
//! - Invariant 11: the reply schema is `ephemeral`, so it never reaches storage or an agent.
//! - Invariants 2 and 9: every reply is causally derived from the intent that caused it.
//! - Invariant 4: the intent route is `Reliable`, and the reply carries an idempotency key
//!   scoped to this emitter and to the intent event id, so a redelivered intent cannot be
//!   spoken twice while two different intents for one wake are both delivered.
//! - Invariant 7: outbound HTTP goes through the SDK's egress-validating client only.
//!
//! # Safety properties of this module
//!
//! No credential is ever held, logged or `Debug`-printed: [`PiperHttpBackend`] rejects an
//! endpoint with embedded credentials, and every error message it produces names the failure
//! without the endpoint path, query, or the synthesized audio. No reply text and no audio is
//! ever logged.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, EgressPolicy, HttpClient, HttpClientConfig, SdkError, SdkResult,
    ThingHandle,
};
use totem_adapter_sdk::totem_core::{
    monotonic_utc_now, Delivery, DeliveryClass, EgressRule, Event, EventKind, Path, PathGlob,
    SchemaPattern,
};
use url::Url;
use uuid::Uuid;

use crate::error::{VoiceError, VoiceResult};
use crate::satellite::{AudioClipStore, MAX_CLIPS, MAX_CLIP_BYTES};
use crate::schemas::{
    sanitize_text, voice_intent, voice_intent_schema, voice_reply, voice_reply_schema, VoiceIntent,
    VoiceReply, MAX_AUDIO_KIND_LEN, MAX_CHANNELS, MAX_SAMPLE_RATE_HZ, MIN_SAMPLE_RATE_HZ,
};

/// Default wall-clock budget for one synthesis call, applied around the backend.
pub const DEFAULT_TTS_TIMEOUT: Duration = Duration::from_secs(15);

/// Hard cap on the decoded audio bytes one utterance may produce (8 MiB).
///
/// A reply longer than this is rejected outright rather than truncated: a partially spoken
/// sentence must never be presented as the whole answer.
pub const MAX_TTS_AUDIO_BYTES: usize = 8 * 1024 * 1024;

/// Hard cap on the characters of one reply that may be synthesized.
pub const MAX_TTS_TEXT_CHARS: usize = 1_000;

/// Cap on the HTTP response body accepted from a speech server (8 MiB).
///
/// Enforced by the SDK client while streaming, so an oversized body is refused before it is
/// fully buffered.
pub const MAX_TTS_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Longest accepted voice label, in characters.
pub const MAX_TTS_VOICE_LABEL_LEN: usize = 64;

/// Longest accepted host string in a speech-server endpoint.
///
/// A DNS name cannot exceed 253 characters
/// ([RFC 1035 section 2.3.4](https://www.rfc-editor.org/rfc/rfc1035#section-2.3.4)).
pub const MAX_TTS_ENDPOINT_HOST_LEN: usize = 253;

/// Longest accepted path or glob string in [`TtsConfig`].
pub const MAX_TTS_GLOB_CHARS: usize = 256;

/// Longest synthesis timeout an operator may configure.
pub const MAX_TTS_TIMEOUT: Duration = Duration::from_secs(120);

/// Longest clip lifetime an operator may configure for a spoken reply.
pub const MAX_TTS_CLIP_TTL: Duration = Duration::from_secs(300);

/// Default lifetime of a spoken-audio clip before it is discarded.
const DEFAULT_TTS_CLIP_TTL: Duration = Duration::from_secs(30);

/// Default number of spoken-audio clips the shared clip store may hold.
const DEFAULT_TTS_MAX_CLIPS: usize = 8;

/// Default per-clip byte cap of the shared clip store (4 MiB).
const DEFAULT_TTS_MAX_CLIP_BYTES: usize = 4 * 1024 * 1024;

/// Capacity of the `Reliable` route used to observe intents.
const TTS_ROUTE_CAPACITY: usize = 64;

/// Stable name of the deterministic in-process test backend.
const MOCK_BACKEND_NAME: &str = "mock";

/// Stable name of the HTTP speech-server backend.
const PIPER_BACKEND_NAME: &str = "piper-http";

/// One synthesized utterance, held in process only.
///
/// This type deliberately does **not** derive `Serialize`/`Deserialize`: audio bytes never
/// travel on the bus (Invariant 10), so there is no wire form for it and no reason to risk one
/// being produced by accident.
#[derive(Debug, Clone, PartialEq)]
pub struct SynthesizedSpeech {
    /// Raw audio bytes in the format named by `kind`. Never empty, never above
    /// [`MAX_TTS_AUDIO_BYTES`].
    pub audio: Vec<u8>,
    /// Audio format label, `1..=`[`MAX_AUDIO_KIND_LEN`] characters of `[a-z0-9_]`, for example
    /// `pcm16le`.
    pub kind: String,
    /// Sample rate in hertz, within `MIN_SAMPLE_RATE_HZ..=MAX_SAMPLE_RATE_HZ`.
    pub sample_rate_hz: u32,
    /// Channel count, within `1..=MAX_CHANNELS`.
    pub channels: u8,
}

impl SynthesizedSpeech {
    /// Validates size, format label, sample rate and channel count against the hard caps.
    ///
    /// Returns [`VoiceError::InvalidPayload`] with a reason that never contains the audio bytes,
    /// so a rejection is safe to log.
    pub fn validate(&self) -> VoiceResult<()> {
        if self.audio.is_empty() {
            return Err(VoiceError::InvalidPayload(
                "synthesized audio must not be empty".to_string(),
            ));
        }
        if self.audio.len() > MAX_TTS_AUDIO_BYTES {
            return Err(VoiceError::InvalidPayload(format!(
                "synthesized audio exceeds the {MAX_TTS_AUDIO_BYTES} byte cap"
            )));
        }
        if !is_valid_audio_kind(&self.kind) {
            return Err(VoiceError::InvalidPayload(format!(
                "audio kind must be 1..={MAX_AUDIO_KIND_LEN} characters of [a-z0-9_]"
            )));
        }
        if self.sample_rate_hz < MIN_SAMPLE_RATE_HZ || self.sample_rate_hz > MAX_SAMPLE_RATE_HZ {
            return Err(VoiceError::InvalidPayload(format!(
                "sample rate must be within {MIN_SAMPLE_RATE_HZ}..={MAX_SAMPLE_RATE_HZ} hertz"
            )));
        }
        if self.channels == 0 || self.channels > MAX_CHANNELS {
            return Err(VoiceError::InvalidPayload(format!(
                "channel count must be within 1..={MAX_CHANNELS}"
            )));
        }
        Ok(())
    }
}

/// Returns `true` if `kind` is `1..=`[`MAX_AUDIO_KIND_LEN`] characters of `[a-z0-9_]`.
///
/// The charset is deliberately tiny: the label is echoed into an
/// [`crate::schemas::AudioStreamHandle`] that a satellite uses to pick a decoder, so it must
/// never contain a path separator, whitespace, a quote or a control character.
fn is_valid_audio_kind(kind: &str) -> bool {
    let mut count = 0usize;
    for ch in kind.chars() {
        if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_') {
            return false;
        }
        count = count.saturating_add(1);
        if count > MAX_AUDIO_KIND_LEN {
            return false;
        }
    }
    count >= 1
}

/// Returns `true` if `label` is `1..=`[`MAX_TTS_VOICE_LABEL_LEN`] characters of `[A-Za-z0-9_.-]`.
///
/// Voice identifiers commonly carry upper case and hyphens (for example `en_US-lessac-medium`),
/// so the allowlist is wider than an audio `kind`, but it still excludes whitespace, quotes,
/// slashes and control characters.
fn is_valid_voice_label(label: &str) -> bool {
    let mut count = 0usize;
    for ch in label.chars() {
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.')) {
            return false;
        }
        count = count.saturating_add(1);
        if count > MAX_TTS_VOICE_LABEL_LEN {
            return false;
        }
    }
    count >= 1
}

/// Rejects a voice label that is not on the allowlist.
fn validate_voice_label(label: &str) -> VoiceResult<()> {
    if is_valid_voice_label(label) {
        Ok(())
    } else {
        Err(VoiceError::InvalidConfig(format!(
            "voice label must be 1..={MAX_TTS_VOICE_LABEL_LEN} characters of [A-Za-z0-9_.-]"
        )))
    }
}

/// Bounds an utterance before it reaches a backend: non-empty, at most
/// [`MAX_TTS_TEXT_CHARS`] characters, and free of control characters.
///
/// Backends apply this even though the adapter already sanitizes, so a direct backend call
/// cannot push an unbounded request body at a speech server.
fn validate_utterance(text: &str) -> VoiceResult<()> {
    if text.trim().is_empty() {
        return Err(VoiceError::InvalidPayload(
            "utterance text must not be empty".to_string(),
        ));
    }
    let mut count = 0usize;
    for ch in text.chars() {
        if ch.is_control() {
            return Err(VoiceError::InvalidPayload(
                "utterance text must not contain control characters".to_string(),
            ));
        }
        count = count.saturating_add(1);
        if count > MAX_TTS_TEXT_CHARS {
            return Err(VoiceError::InvalidPayload(format!(
                "utterance text must be at most {MAX_TTS_TEXT_CHARS} characters"
            )));
        }
    }
    Ok(())
}

/// Builds a [`VoiceError::Backend`] whose message never contains an endpoint, a credential or
/// audio bytes.
fn backend_failure(backend: &str, message: &str) -> VoiceError {
    VoiceError::Backend {
        backend: backend.to_string(),
        message: message.to_string(),
    }
}

/// Describes an SDK transport failure without echoing the endpoint, its query, or any body.
fn describe_transport_error(err: &SdkError) -> String {
    match err {
        SdkError::HttpStatus { status, .. } => {
            format!("speech server returned HTTP status {status}")
        }
        SdkError::Json(_) => "speech server returned a malformed JSON response".to_string(),
        SdkError::PayloadTooLarge { limit, .. } => {
            format!("speech server response exceeded the {limit} byte cap")
        }
        SdkError::Timeout(_) => "speech server request timed out".to_string(),
        SdkError::EgressDenied(_) => {
            "speech server endpoint is not permitted by the adapter egress policy".to_string()
        }
        other => format!("speech server request failed ({})", other.error_code()),
    }
}

/// A pluggable text-to-speech engine.
///
/// Implementations keep the audio in process; nothing they return may be placed on the bus
/// except through [`crate::schemas::AudioStreamHandle`].
#[async_trait]
pub trait TtsBackend: Send + Sync + 'static {
    /// Short stable backend name, for example `"mock"` or `"piper-http"`. Never contains a
    /// credential.
    fn name(&self) -> &'static str;

    /// Synthesizes one utterance. The audio stays in process; it never travels on the bus.
    async fn synthesize(&self, text: &str, voice: Option<&str>) -> VoiceResult<SynthesizedSpeech>;
}

/// Recorded state of the deterministic mock backend.
#[derive(Debug, Default)]
struct MockState {
    /// Number of accepted `synthesize` calls.
    calls: u64,
    /// Text of the last accepted call, bounded by [`MAX_TTS_TEXT_CHARS`].
    last_text: Option<String>,
    /// Voice label of the last accepted call, bounded by [`MAX_TTS_VOICE_LABEL_LEN`].
    last_voice: Option<String>,
    /// Whether the next accepted call must fail.
    fail_next: bool,
}

/// Deterministic in-process backend for tests and offline development.
///
/// The audio is exactly `MOCK-TTS:<text>` as UTF-8 bytes, so assertions never depend on a model,
/// a clock or a network. It holds no credential and no unbounded buffer: the recorded text and
/// voice are bounded by the same caps the real path enforces.
#[derive(Debug)]
pub struct MockTtsBackend {
    state: Mutex<MockState>,
}

impl MockTtsBackend {
    /// Creates a mock backend with no recorded calls.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MockState::default()),
        }
    }

    /// Arms the backend so the next accepted `synthesize` call returns
    /// [`VoiceError::Backend`]. The flag is consumed by that one call.
    pub fn fail_next(&self) {
        self.state.lock().fail_next = true;
    }

    /// Returns how many calls have been accepted so far.
    pub fn calls(&self) -> u64 {
        self.state.lock().calls
    }

    /// Returns the text of the last accepted call, if any.
    pub fn last_text(&self) -> Option<String> {
        self.state.lock().last_text.clone()
    }

    /// Returns the voice label of the last accepted call, if any.
    pub fn last_voice(&self) -> Option<String> {
        self.state.lock().last_voice.clone()
    }
}

impl Default for MockTtsBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl TtsBackend for MockTtsBackend {
    fn name(&self) -> &'static str {
        MOCK_BACKEND_NAME
    }

    async fn synthesize(&self, text: &str, voice: Option<&str>) -> VoiceResult<SynthesizedSpeech> {
        // Validate before recording: an unvalidated string is never retained.
        validate_utterance(text)?;
        if let Some(label) = voice {
            validate_voice_label(label)?;
        }

        let mut guard = self.state.lock();
        guard.calls = guard.calls.saturating_add(1);
        guard.last_text = Some(text.to_string());
        guard.last_voice = voice.map(String::from);
        if std::mem::take(&mut guard.fail_next) {
            return Err(backend_failure(
                MOCK_BACKEND_NAME,
                "mock backend was armed to fail this call",
            ));
        }
        drop(guard);

        Ok(SynthesizedSpeech {
            audio: format!("MOCK-TTS:{text}").into_bytes(),
            kind: "pcm16le".to_string(),
            sample_rate_hz: 16_000,
            channels: 1,
        })
    }
}

/// Request body of Totem's own speech-server contract.
#[derive(Serialize)]
struct SynthesizeRequest<'a> {
    /// The utterance to speak, already validated by [`validate_utterance`].
    text: &'a str,
    /// Optional voice label, omitted from the JSON when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    voice: Option<&'a str>,
}

/// Response body of Totem's own speech-server contract.
#[derive(Deserialize)]
struct SynthesizeResponse {
    /// Standard base64 ([RFC 4648 section 4](https://www.rfc-editor.org/rfc/rfc4648#section-4))
    /// encoding of the audio bytes.
    audio_base64: String,
    /// Audio format label.
    kind: String,
    /// Sample rate in hertz.
    sample_rate_hz: u32,
    /// Channel count.
    channels: u8,
}

/// HTTP backend for a locally hosted speech server.
///
/// The wire contract is Totem's own small JSON contract (see the module docs); compatibility
/// with any vendor API is **not** claimed, and the name refers to the open-source Piper
/// text-to-speech project ([rhasspy/piper](https://github.com/rhasspy/piper)) only to say which
/// kind of local engine this backend is meant to sit in front of.
///
/// The endpoint must be `http` or `https`, must have a host, and must not embed credentials:
/// a credential in a URL would end up in error strings, logs and process listings. Egress is
/// enforced by the SDK client on every request, including after DNS resolution, so a rebinding
/// name cannot reach an address the adapter's [`EgressRule`] forbids.
pub struct PiperHttpBackend {
    /// Hardened SDK client; the only outbound path this backend has.
    client: HttpClient,
    /// Validated endpoint. Never logged: only [`Self::endpoint_origin`] is safe to print.
    endpoint: Url,
    /// Default voice label used when a call passes none.
    voice: Option<String>,
    /// Per-utterance decoded audio cap, checked before allocating the decoded copy.
    max_audio_bytes: usize,
}

impl fmt::Debug for PiperHttpBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The endpoint path and query may carry deployment details; print the origin only.
        f.debug_struct("PiperHttpBackend")
            .field("name", &PIPER_BACKEND_NAME)
            .field("endpoint_origin", &self.endpoint_origin())
            .field("default_voice", &self.voice)
            .field("max_audio_bytes", &self.max_audio_bytes)
            .finish()
    }
}

impl PiperHttpBackend {
    /// Creates a backend for `endpoint` under `egress`.
    ///
    /// Rejects a non-`http(s)` scheme, a missing or implausibly long host, and any embedded
    /// username or password.
    pub fn new(endpoint: Url, egress: EgressPolicy) -> VoiceResult<Self> {
        if !matches!(endpoint.scheme(), "http" | "https") {
            return Err(VoiceError::InvalidConfig(
                "speech server endpoint must use the http or https scheme".to_string(),
            ));
        }
        let host = endpoint.host_str().ok_or_else(|| {
            VoiceError::InvalidConfig("speech server endpoint is missing a host".to_string())
        })?;
        if host.is_empty()
            || host.len() > MAX_TTS_ENDPOINT_HOST_LEN
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
        {
            return Err(VoiceError::InvalidConfig(
                "speech server endpoint host is empty, too long, or has unsupported characters"
                    .to_string(),
            ));
        }
        if !endpoint.username().is_empty() || endpoint.password().is_some() {
            return Err(VoiceError::InvalidConfig(
                "speech server endpoint must not embed credentials".to_string(),
            ));
        }

        let config = HttpClientConfig::new(egress)
            .request_timeout(DEFAULT_TTS_TIMEOUT)
            .max_response_bytes(MAX_TTS_RESPONSE_BYTES);
        let client = HttpClient::new(config).map_err(|err| {
            VoiceError::InvalidConfig(format!(
                "failed to build the speech server HTTP client ({})",
                err.error_code()
            ))
        })?;

        Ok(Self {
            client,
            endpoint,
            voice: None,
            max_audio_bytes: MAX_TTS_AUDIO_BYTES,
        })
    }

    /// Sets the default voice label used when [`TtsBackend::synthesize`] is called with `None`.
    ///
    /// The label is validated before it is ever sent, so an invalid value fails the call rather
    /// than being silently altered.
    pub fn with_voice(mut self, voice: impl Into<String>) -> Self {
        self.voice = Some(voice.into());
        self
    }

    /// Returns `scheme://host:port` only, which is safe to log.
    ///
    /// The path and query are deliberately excluded: they are deployment details and may carry
    /// a deployment-specific key.
    pub fn endpoint_origin(&self) -> String {
        let scheme = self.endpoint.scheme();
        // `new` rejects a hostless endpoint, so this branch is unreachable in practice; it
        // exists so the function never panics and never prints a placeholder host.
        let Some(host) = self.endpoint.host_str() else {
            return format!("{scheme}://unspecified");
        };
        match self.endpoint.port_or_known_default() {
            Some(port) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://{host}"),
        }
    }
}

#[async_trait]
impl TtsBackend for PiperHttpBackend {
    fn name(&self) -> &'static str {
        PIPER_BACKEND_NAME
    }

    async fn synthesize(&self, text: &str, voice: Option<&str>) -> VoiceResult<SynthesizedSpeech> {
        validate_utterance(text)?;
        let effective_voice = match voice.or(self.voice.as_deref()) {
            Some(label) => {
                validate_voice_label(label)?;
                Some(label)
            }
            None => None,
        };

        let body = SynthesizeRequest {
            text,
            voice: effective_voice,
        };
        let response: SynthesizeResponse = self
            .client
            .post_json(self.endpoint.as_str(), &body)
            .await
            .map_err(|err| backend_failure(PIPER_BACKEND_NAME, &describe_transport_error(&err)))?;

        if response.audio_base64.is_empty() {
            return Err(backend_failure(
                PIPER_BACKEND_NAME,
                "speech server returned no audio",
            ));
        }
        // Reject an oversized payload from its encoded length before allocating the decoded
        // copy: base64 expands by at most 4/3, so this bound is conservative and never rejects
        // audio that would have fitted.
        let encoded_upper_bound = response
            .audio_base64
            .len()
            .saturating_div(4)
            .saturating_mul(3);
        if encoded_upper_bound > self.max_audio_bytes {
            return Err(backend_failure(
                PIPER_BACKEND_NAME,
                "speech server returned more audio than the per-utterance cap",
            ));
        }

        let audio = STANDARD
            .decode(response.audio_base64.as_bytes())
            .map_err(|_| {
                backend_failure(
                    PIPER_BACKEND_NAME,
                    "speech server returned audio that is not valid base64",
                )
            })?;

        let speech = SynthesizedSpeech {
            audio,
            kind: response.kind,
            sample_rate_hz: response.sample_rate_hz,
            channels: response.channels,
        };
        speech.validate().map_err(|_| {
            backend_failure(
                PIPER_BACKEND_NAME,
                "speech server returned audio that failed validation",
            )
        })?;
        Ok(speech)
    }
}

/// Configuration for [`TtsAdapter`].
#[derive(Debug, Clone, PartialEq)]
pub struct TtsConfig {
    /// Path prefix this adapter owns, for example `/home/voice/tts`.
    pub owned_prefix: String,
    /// Glob where `voice.intent@1` is observed, for example `/home/**`.
    pub subscribe_glob: String,
    /// Glob where `voice.reply@1` is emitted; normally the same as `subscribe_glob`.
    pub emit_glob: String,
    /// Voice label passed to the backend, or `None` for the backend's own default.
    pub voice: Option<String>,
    /// Wall-clock budget for one synthesis call.
    pub timeout: Duration,
    /// Lifetime of a spoken-audio clip in the shared clip store.
    pub clip_ttl: Duration,
    /// Maximum number of spoken-audio clips the shared clip store may hold.
    pub max_clips: usize,
    /// Maximum bytes one spoken-audio clip may hold.
    pub max_clip_bytes: usize,
    /// Sandbox egress rule declared in the manifest; defaults to loopback only.
    pub egress: EgressRule,
}

impl TtsConfig {
    /// Creates a configuration with the documented defaults: timeout
    /// [`DEFAULT_TTS_TIMEOUT`], clip lifetime 30 s, 8 clips, 4 MiB per clip, and loopback-only
    /// egress.
    pub fn new(
        owned_prefix: impl Into<String>,
        subscribe_glob: impl Into<String>,
        emit_glob: impl Into<String>,
    ) -> VoiceResult<Self> {
        let config = Self {
            owned_prefix: owned_prefix.into(),
            subscribe_glob: subscribe_glob.into(),
            emit_glob: emit_glob.into(),
            voice: None,
            timeout: DEFAULT_TTS_TIMEOUT,
            clip_ttl: DEFAULT_TTS_CLIP_TTL,
            max_clips: DEFAULT_TTS_MAX_CLIPS,
            max_clip_bytes: DEFAULT_TTS_MAX_CLIP_BYTES,
            egress: EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            },
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the voice label, rejecting anything outside the allowlist.
    pub fn with_voice(mut self, voice: impl Into<String>) -> VoiceResult<Self> {
        let voice = voice.into();
        validate_voice_label(&voice)?;
        self.voice = Some(voice);
        Ok(self)
    }

    /// Sets the synthesis timeout, rejecting zero and anything above [`MAX_TTS_TIMEOUT`].
    pub fn with_timeout(mut self, timeout: Duration) -> VoiceResult<Self> {
        self.timeout = timeout;
        self.validate()?;
        Ok(self)
    }

    /// Sets the clip store limits, rejecting zero and anything above the crate-wide caps.
    pub fn with_clip_limits(mut self, max_clips: usize, max_clip_bytes: usize) -> VoiceResult<Self> {
        self.max_clips = max_clips;
        self.max_clip_bytes = max_clip_bytes;
        self.validate()?;
        Ok(self)
    }

    /// Sets the manifest egress rule. A rule is validated by `totem-core` when the manifest is
    /// built, so no check is needed here.
    pub fn with_egress(mut self, egress: EgressRule) -> Self {
        self.egress = egress;
        self
    }

    /// Validates every path, glob, label, duration and limit.
    pub fn validate(&self) -> VoiceResult<()> {
        for candidate in [&self.owned_prefix, &self.subscribe_glob, &self.emit_glob] {
            if candidate.is_empty() || candidate.len() > MAX_TTS_GLOB_CHARS {
                return Err(VoiceError::InvalidConfig(format!(
                    "paths and globs must be 1..={MAX_TTS_GLOB_CHARS} bytes"
                )));
            }
            if candidate.chars().any(char::is_control) {
                return Err(VoiceError::InvalidConfig(
                    "paths and globs must not contain control characters".to_string(),
                ));
            }
        }
        Path::new(self.owned_prefix.as_str()).map_err(|_| {
            VoiceError::InvalidConfig("owned_prefix must be a valid Totem path".to_string())
        })?;
        PathGlob::new(self.subscribe_glob.as_str()).map_err(|_| {
            VoiceError::InvalidConfig("subscribe_glob must be a valid Totem path glob".to_string())
        })?;
        PathGlob::new(self.emit_glob.as_str()).map_err(|_| {
            VoiceError::InvalidConfig("emit_glob must be a valid Totem path glob".to_string())
        })?;

        if let Some(voice) = &self.voice {
            validate_voice_label(voice)?;
        }
        if self.timeout.is_zero() || self.timeout > MAX_TTS_TIMEOUT {
            return Err(VoiceError::InvalidConfig(format!(
                "timeout must be within 1ms..={MAX_TTS_TIMEOUT:?}"
            )));
        }
        if self.clip_ttl.is_zero() || self.clip_ttl > MAX_TTS_CLIP_TTL {
            return Err(VoiceError::InvalidConfig(format!(
                "clip_ttl must be within 1ms..={MAX_TTS_CLIP_TTL:?}"
            )));
        }
        if self.max_clips == 0 || self.max_clips > MAX_CLIPS {
            return Err(VoiceError::InvalidConfig(format!(
                "max_clips must be within 1..={MAX_CLIPS}"
            )));
        }
        if self.max_clip_bytes == 0 || self.max_clip_bytes > MAX_CLIP_BYTES {
            return Err(VoiceError::InvalidConfig(format!(
                "max_clip_bytes must be within 1..={MAX_CLIP_BYTES}"
            )));
        }
        Ok(())
    }
}

/// Shared, bounded state of a running [`TtsAdapter`].
#[derive(Clone)]
pub struct TtsState {
    /// The speech engine. Held behind an `Arc` so the run loop and tests share one instance.
    pub backend: Arc<dyn TtsBackend>,
    /// The same bounded, single-use clip store the wake audio uses (Invariant 10).
    pub clips: Arc<AudioClipStore>,
    /// Validated adapter configuration.
    pub config: TtsConfig,
}

impl fmt::Debug for TtsState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Print the backend name only: never the reply text, the audio, or an endpoint.
        f.debug_struct("TtsState")
            .field("backend", &self.backend.name())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Stage 4 adapter: observes `voice.intent@1` and speaks its `reply_text` back.
///
/// It mounts no Things. It observes intents under `subscribe_glob` and emits the reply on the
/// intent's own path, so the satellite that asked is the one that speaks.
pub struct TtsAdapter {
    /// Validated configuration.
    config: TtsConfig,
    /// Speech engine.
    backend: Arc<dyn TtsBackend>,
    /// Shared bounded clip store for spoken audio.
    clips: Arc<AudioClipStore>,
}

impl TtsAdapter {
    /// Creates the adapter after validating `config`.
    pub fn new(
        config: TtsConfig,
        backend: Arc<dyn TtsBackend>,
        clips: Arc<AudioClipStore>,
    ) -> VoiceResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            backend,
            clips,
        })
    }

    /// Returns the validated configuration.
    pub fn config(&self) -> &TtsConfig {
        &self.config
    }

    /// Builds the runnable [`AdapterApp`].
    ///
    /// Declares the two schemas this adapter speaks (`voice.intent@1` parsed, `voice.reply@1`
    /// emitted), an `Emit` grant for `voice.reply@1` on `emit_glob`, a `Receive` grant for
    /// `voice.intent@1` on `subscribe_glob`, and the manifest egress rule.
    ///
    /// Mounts this adapter's **own** Thing at `owned_prefix` and emits `voice.reply@1` on it:
    /// Invariant 1 (the owner-fact rule) forbids a `Fact` on a Thing owned by another principal,
    /// so a reply is never written onto the satellite's Thing. The satellite that must speak is
    /// read from [`VoiceIntent::satellite_path`] and carried in [`VoiceReply::satellite_path`].
    pub fn build(self) -> VoiceResult<AdapterApp<TtsState>> {
        let Self {
            config,
            backend,
            clips,
        } = self;

        let owned_prefix = config.owned_prefix.clone();
        let subscribe_glob = config.subscribe_glob.clone();
        let emit_glob = config.emit_glob.clone();
        let egress = config.egress.clone();
        let state = TtsState {
            backend,
            clips,
            config,
        };

        let app = AdapterApp::builder("totem-adapter-voice-tts", owned_prefix.as_str())
            .map_err(VoiceError::Sdk)?
            .egress(egress)
            .register_schema(voice_intent_schema())
            .register_schema(voice_reply_schema())
            .emit_schema(voice_reply())
            .allow_receive(subscribe_glob.as_str(), SchemaPattern::Exact(voice_intent()))
            .map_err(VoiceError::Sdk)?
            .allow_emit(emit_glob.as_str(), SchemaPattern::Exact(voice_reply()))
            .map_err(VoiceError::Sdk)?
            .mount_thing(owned_prefix.as_str(), vec![voice_reply()], Vec::new())
            .map_err(VoiceError::Sdk)?
            .with_state(state)
            .on_run(run_loop)
            .build()
            .map_err(VoiceError::Sdk)?;
        Ok(app)
    }
}

/// Observes intents until shutdown, speaking each one that carries a reply.
///
/// Every await is raced against `rt.shutdown()`, so a supervisor stop is never blocked by a
/// slow backend. A delivery is acknowledged once it has been handled, so a `Reliable` route
/// does not redeliver an intent that was already spoken or already found to have nothing to
/// say.
async fn run_loop(rt: AdapterRuntime<TtsState>) -> SdkResult<()> {
    let subscribe_glob = rt.state().config.subscribe_glob.clone();
    let subscription = rt.subscribe_observer(
        subscribe_glob.as_str(),
        SchemaPattern::Exact(voice_intent()),
        DeliveryClass::Reliable {
            capacity: TTS_ROUTE_CAPACITY,
        },
    )?;

    let mut shutdown = rt.shutdown();
    loop {
        if *shutdown.borrow() {
            break;
        }

        let delivery = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            maybe_delivery = subscription.recv() => maybe_delivery,
        };
        let Some(delivery) = delivery else {
            break;
        };

        let Delivery { event, ack } = delivery;
        // Captured before the event is moved into the speaking future so the failure log can
        // name the intent without borrowing it back.
        let log_path = event.path.clone();
        let log_event_id = event.id;
        let mut ack = ack;

        let spoken = speak_intent(rt.clone(), event);
        tokio::select! {
            changed = shutdown.changed() => {
                if let Some(handle) = ack.take() {
                    handle.ack();
                }
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            result = spoken => {
                if let Err(err) = result {
                    tracing::warn!(
                        path = %log_path,
                        event_id = %log_event_id,
                        error = ?err,
                        "voice reply was not produced; no voice.reply@1 emitted"
                    );
                }
                if let Some(handle) = ack.take() {
                    handle.ack();
                }
            }
        }
    }

    Ok(())
}

/// Speaks one intent's `reply_text`, emitting at most one `voice.reply@1` Fact.
///
/// Returns `Ok(())` without emitting anything when the intent has no reply text, and an error
/// when the intent is malformed or synthesis fails. In every failure case no reply event is
/// emitted, so a satellite never plays or announces an answer that was not produced.
async fn speak_intent(rt: AdapterRuntime<TtsState>, intent_event: Event) -> VoiceResult<()> {
    // The serde error is deliberately not formatted into the message: for a `from_value` failure
    // it can quote a fragment of the payload, which may contain the very reply text we must never
    // log.
    let intent: VoiceIntent = serde_json::from_value(intent_event.payload.clone()).map_err(|_| {
        VoiceError::InvalidPayload("voice.intent@1 payload did not match the schema".to_string())
    })?;
    intent.validate()?;

    let Some(raw_text) = intent.reply_text.as_deref() else {
        return Ok(());
    };
    if raw_text.trim().is_empty() {
        return Ok(());
    }
    let text = sanitize_text(raw_text, MAX_TTS_TEXT_CHARS)?;

    let state = rt.state();
    let backend = Arc::clone(&state.backend);
    let voice = state.config.voice.clone();
    let synthesized = match tokio::time::timeout(
        state.config.timeout,
        backend.synthesize(&text, voice.as_deref()),
    )
    .await
    {
        Ok(Ok(speech)) => speech,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            return Err(backend_failure(
                backend.name(),
                "speech synthesis exceeded the configured timeout",
            ))
        }
    };
    synthesized.validate()?;

    let SynthesizedSpeech {
        audio,
        kind,
        sample_rate_hz,
        channels,
    } = synthesized;
    let handle = state.clips.insert(
        Uuid::now_v7(),
        audio,
        &kind,
        sample_rate_hz,
        channels,
        state.config.clip_ttl,
    )?;

    let reply = VoiceReply {
        wake_id: intent.wake_id,
        // The reply is emitted on this adapter's own Thing (Invariant 1, the owner-fact rule), so
        // the satellite that must speak is the one the intent named, not the intent's own path.
        satellite_path: intent.satellite_path.clone(),
        text,
        audio: Some(handle),
        voice,
        spoken_at: monotonic_utc_now(),
    };
    reply.validate()?;

    let payload = serde_json::to_value(&reply).map_err(|_| {
        VoiceError::InvalidPayload("voice.reply@1 payload could not be serialized".to_string())
    })?;
    let Some(thing) = own_thing(&rt) else {
        return Err(VoiceError::InvalidPayload(
            "this adapter's own reply Thing is not mounted".to_string(),
        ));
    };
    let origin = rt.ctx().manifest().principal_kind.origin();
    // Derived from the intent, so trace id, hop budget and monotonic provenance (including any
    // taint) carry over and cannot be laundered here (Invariants 2 and 9).
    let reply_event = Event::derived_from(
        &intent_event,
        thing.id(),
        thing.path().clone(),
        voice_reply(),
        payload,
        EventKind::Fact,
        rt.principal().clone(),
        origin,
    )
    // One spoken answer per intent event: one wake can legitimately produce two replies (the
    // "I need you to approve that." announcement and the outcome that follows it), so keying on
    // the wake id would let a reliable route drop the second. A redelivery of the same intent
    // still deduplicates on this emitter-scoped key.
    .with_idempotency_key(format!("voice-reply:{}", intent_event.id));

    rt.ctx().emit(reply_event).map_err(VoiceError::Core)?;
    Ok(())
}

/// This adapter's own mounted Thing, the only Thing it may emit `Fact`s on.
fn own_thing(rt: &AdapterRuntime<TtsState>) -> Option<ThingHandle> {
    rt.thing(rt.state().config.owned_prefix.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> TtsConfig {
        TtsConfig::new("/home/voice/tts", "/home/**", "/home/**").expect("sample config is valid")
    }

    fn loopback_egress() -> EgressPolicy {
        EgressPolicy::from_rule(EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string()],
        })
    }

    fn speech_with(audio: Vec<u8>) -> SynthesizedSpeech {
        SynthesizedSpeech {
            audio,
            kind: "pcm16le".to_string(),
            sample_rate_hz: 16_000,
            channels: 1,
        }
    }

    #[tokio::test]
    async fn mock_backend_audio_is_deterministic() {
        let backend = MockTtsBackend::new();
        assert_eq!(backend.name(), "mock");

        let first = backend
            .synthesize("hello there", None)
            .await
            .expect("mock synthesis succeeds");
        assert_eq!(first.audio, b"MOCK-TTS:hello there".to_vec());
        assert_eq!(first.kind, "pcm16le");
        assert_eq!(first.sample_rate_hz, 16_000);
        assert_eq!(first.channels, 1);

        let second = backend
            .synthesize("hello there", None)
            .await
            .expect("mock synthesis is repeatable");
        assert_eq!(first, second);
        assert_eq!(backend.calls(), 2);
    }

    #[tokio::test]
    async fn mock_backend_records_calls_and_fails_once() {
        let backend = MockTtsBackend::new();
        assert_eq!(backend.calls(), 0);
        assert_eq!(backend.last_text(), None);
        assert_eq!(backend.last_voice(), None);

        backend.fail_next();
        let err = backend
            .synthesize("first", Some("en_us-lessac-medium"))
            .await
            .expect_err("an armed backend must fail");
        assert!(matches!(err, VoiceError::Backend { .. }));
        assert_eq!(backend.calls(), 1);
        assert_eq!(backend.last_text().as_deref(), Some("first"));
        assert_eq!(backend.last_voice().as_deref(), Some("en_us-lessac-medium"));

        // The armed failure is consumed: the next call succeeds and updates the record.
        let ok = backend
            .synthesize("second", None)
            .await
            .expect("the failure flag is single-use");
        assert_eq!(ok.audio, b"MOCK-TTS:second".to_vec());
        assert_eq!(backend.calls(), 2);
        assert_eq!(backend.last_text().as_deref(), Some("second"));
        assert_eq!(backend.last_voice(), None);
    }

    #[tokio::test]
    async fn mock_backend_rejects_unbounded_or_control_text() {
        let backend = MockTtsBackend::new();
        let long = "a".repeat(MAX_TTS_TEXT_CHARS + 1);
        let err = backend
            .synthesize(&long, None)
            .await
            .expect_err("oversized text must be rejected");
        assert!(matches!(err, VoiceError::InvalidPayload(_)));

        let err = backend
            .synthesize("bad\u{0007}text", None)
            .await
            .expect_err("control characters must be rejected");
        assert!(matches!(err, VoiceError::InvalidPayload(_)));

        let err = backend
            .synthesize("ok", Some("not a label"))
            .await
            .expect_err("an invalid voice label must be rejected");
        assert!(matches!(err, VoiceError::InvalidConfig(_)));

        // Rejected calls are never recorded.
        assert_eq!(backend.calls(), 0);
    }

    #[test]
    fn config_defaults_are_documented_values() {
        let config = sample_config();
        assert_eq!(config.timeout, DEFAULT_TTS_TIMEOUT);
        assert_eq!(config.timeout, Duration::from_secs(15));
        assert_eq!(config.clip_ttl, Duration::from_secs(30));
        assert_eq!(config.max_clips, 8);
        assert_eq!(config.max_clip_bytes, 4 * 1024 * 1024);
        assert_eq!(config.voice, None);
        assert_eq!(
            config.egress,
            EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()]
            }
        );
        assert!(config.validate().is_ok());
    }

    #[test]
    fn config_validation_rejects_bad_values() {
        assert!(TtsConfig::new("home", "/home/**", "/home/**").is_err());
        assert!(TtsConfig::new("/home", "home/**", "/home/**").is_err());
        assert!(TtsConfig::new("/home", "/home/**", "").is_err());
        assert!(TtsConfig::new("/home", "/home/**", "/home/\u{0007}**").is_err());
        assert!(TtsConfig::new("/home", "/home/**", "/home/**")
            .expect("sample config")
            .with_voice("not a label")
            .is_err());
        assert!(sample_config().with_voice("").is_err());
        assert!(sample_config().with_voice("en_US-lessac-medium").is_ok());

        assert!(sample_config().with_timeout(Duration::ZERO).is_err());
        assert!(sample_config()
            .with_timeout(MAX_TTS_TIMEOUT + Duration::from_secs(1))
            .is_err());
        assert!(sample_config()
            .with_timeout(Duration::from_secs(5))
            .is_ok());

        assert!(sample_config().with_clip_limits(0, 1024).is_err());
        assert!(sample_config().with_clip_limits(MAX_CLIPS + 1, 1024).is_err());
        assert!(sample_config().with_clip_limits(1, 0).is_err());
        assert!(sample_config()
            .with_clip_limits(1, MAX_CLIP_BYTES + 1)
            .is_err());
        assert!(sample_config().with_clip_limits(2, 1024).is_ok());

        assert!(sample_config()
            .with_egress(EgressRule::None)
            .validate()
            .is_ok());
    }

    #[test]
    fn synthesized_speech_validation_rejects_bad_audio() {
        assert!(speech_with(vec![1, 2, 3]).validate().is_ok());

        assert!(speech_with(Vec::new()).validate().is_err());
        assert!(speech_with(vec![0u8; MAX_TTS_AUDIO_BYTES + 1])
            .validate()
            .is_err());

        let mut upper_kind = speech_with(vec![1]);
        upper_kind.kind = "PCM16".to_string();
        assert!(upper_kind.validate().is_err());

        let mut empty_kind = speech_with(vec![1]);
        empty_kind.kind = String::new();
        assert!(empty_kind.validate().is_err());

        let mut long_kind = speech_with(vec![1]);
        long_kind.kind = "a".repeat(MAX_AUDIO_KIND_LEN + 1);
        assert!(long_kind.validate().is_err());

        let mut separator_kind = speech_with(vec![1]);
        separator_kind.kind = "pcm/16".to_string();
        assert!(separator_kind.validate().is_err());

        let mut low_rate = speech_with(vec![1]);
        low_rate.sample_rate_hz = MIN_SAMPLE_RATE_HZ - 1;
        assert!(low_rate.validate().is_err());

        let mut high_rate = speech_with(vec![1]);
        high_rate.sample_rate_hz = MAX_SAMPLE_RATE_HZ + 1;
        assert!(high_rate.validate().is_err());

        let mut zero_channels = speech_with(vec![1]);
        zero_channels.channels = 0;
        assert!(zero_channels.validate().is_err());

        let mut many_channels = speech_with(vec![1]);
        many_channels.channels = MAX_CHANNELS + 1;
        assert!(many_channels.validate().is_err());
    }

    #[test]
    fn piper_backend_rejects_unsafe_endpoints() {
        let file_url = Url::parse("file:///tmp/speech").expect("valid file url");
        assert!(PiperHttpBackend::new(file_url, loopback_egress()).is_err());

        let credentialed = Url::parse("http://operator@127.0.0.1:5000/synth").expect("valid url");
        assert!(PiperHttpBackend::new(credentialed, loopback_egress()).is_err());
    }

    #[test]
    fn piper_endpoint_origin_never_leaks_path_or_query() {
        let endpoint = Url::parse("http://127.0.0.1:5000/v1/synth?mode=fast").expect("valid url");
        let backend = PiperHttpBackend::new(endpoint, loopback_egress())
            .expect("a loopback http endpoint is accepted");
        assert_eq!(backend.name(), "piper-http");
        assert_eq!(backend.endpoint_origin(), "http://127.0.0.1:5000");

        let debug = format!("{backend:?}");
        assert!(debug.contains("http://127.0.0.1:5000"));
        assert!(!debug.contains("synth"));
        assert!(!debug.contains("mode=fast"));
    }
}
