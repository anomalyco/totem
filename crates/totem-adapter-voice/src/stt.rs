//! Stage 2 of the voice pipeline: speech-to-text with a pluggable backend.
//!
//! # What this module does
//!
//! It observes `voice.wake@1` events emitted by other adapters' satellites, redeems the
//! wake's out-of-band audio handle against the in-process [`AudioClipStore`], transcribes the
//! clip through an [`SttBackend`] and emits one `voice.transcript@1` fact on **its own Thing**,
//! mounted at [`SttConfig::owned_prefix`], causally derived from the wake event. Invariant 1
//! (the owner-fact rule) forbids a `Fact` on a Thing owned by another principal, so a transcript
//! is never written onto the satellite's Thing: the waking satellite travels in
//! [`VoiceTranscript::satellite_path`] instead. It is a transform adapter that sits on top of the
//! satellite adapters (PRINCIPLES.md principle 2, "adapters stack").
//!
//! # Why the transcript schema is ephemeral by default
//!
//! A transcript is the text of a private conversation. `research/PRIMITIVES.md` invariant 11
//! says sensitive data is labelled, and that `ephemeral` means live only, never delivered to
//! storage, while `private` means never delivered to an LLM adapter unless a grant names the
//! schema. `voice.transcript@1` is registered `ephemeral`, so `totem-core` denies it to
//! `SubscriberClass::Storage` and `SubscriberClass::Agent` principals even when those hold a
//! `Receive /**` grant — a private conversation must never reach a Recorder, and an agent only
//! ever sees it because a grant names the schema, which is the user's consent. RULES.md rule 4
//! puts the same rule in one line: everything is observable, except what must not be kept.
//! [`SttConfig::retain_transcripts`] therefore defaults to `false`.
//!
//! # What the retained opt-in costs
//!
//! Setting [`SttConfig::with_retained_transcripts`] to `true` is a deliberate, separately
//! granted act with two costs:
//!
//! 1. It registers the separate, **non-ephemeral** `voice.transcript.retained@1` schema and
//!    declares its own `Emit` grant. Until that grant exists nothing can be stored; the
//!    capability-diff gate in RULES.md shows the widening to a reviewer.
//! 2. The operator accepts that conversations in the subscribed subtree become storable: a
//!    Recorder that is granted that schema may keep them. The ephemeral event is still
//!    emitted alongside, so live flows keep working without retention.
//!
//! When `retain_transcripts` is `false` this adapter never registers the retained schema,
//! never declares its grant and never emits it. Each voice adapter registers only the schemas
//! it emits or parses, so `voice.transcript.retained@1` is registered here and nowhere else,
//! and only inside the retain branch.
//!
//! # Why the backend can never upgrade speaker trust
//!
//! A voice satellite is registered as `PrincipalKind::ExternalUntrusted`, because an
//! unrecognised voice is not an authenticated person (invariant 9). The transcript's speaker
//! claim is computed by [`combine_speaker`], which only ever *lowers* trust: when both the
//! wake and the backend report a claim the stricter one wins, and the wake always carries a
//! claim (defaulting to [`SpeakerClaim::unverified`]). A speech backend is a model that can be
//! wrong or be fed crafted audio, so a "verified" answer from it can never raise a claim above
//! what the wake carried; downstream [`crate::guard`] then refuses critical actuation for an
//! unverified speaker.
//!
//! # Audio bytes stay in process
//!
//! Audio never travels on the bus: the wake carries only a handle id (invariant 10), and the
//! bytes live in the bounded [`AudioClipStore`]. This module reads them in process, hands them
//! to the backend, and emits only text. No audio byte and no transcript text is ever logged or
//! included in an error message.
//!
//! # Wire contract of [`WhisperHttpBackend`]
//!
//! Totem's own small JSON contract for a **locally hosted** speech server: `POST` the
//! configured endpoint with `{"audio_base64", "kind", "sample_rate_hz", "channels", "model"?,
//! "language"?}` and expect `{"text", "confidence"?, "language"?}`. Compatibility with any
//! vendor API is **not** claimed: the name refers to the open-source Whisper speech-recognition
//! project ([openai/whisper](https://github.com/openai/whisper)) only to say which kind of local
//! model this backend is meant to sit in front of, and a server that speaks a different
//! contract needs its own backend. Audio is base64-encoded per
//! [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648); the language tag is validated against
//! the `[a-zA-Z_-]` subset of the BCP 47 shape described in
//! [RFC 5646](https://www.rfc-editor.org/rfc/rfc5646).
//!
//! # Invariants this module upholds
//!
//! - Never panics: every failure is a typed [`VoiceError`].
//! - Every collection and string is capped by a documented `pub const`.
//! - No credential, endpoint path, endpoint query, audio byte or transcript text ever reaches
//!   a log line, an error message or a `Debug` output.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use totem_adapter_sdk::{
    AdapterApp, AdapterRuntime, EgressPolicy, HttpClient, HttpClientConfig, SdkError, SdkResult,
    ThingHandle,
};
use totem_adapter_sdk::totem_core::{
    monotonic_utc_now, validate_sandbox_capabilities, Delivery, DeliveryClass, EgressRule, Event,
    Path, PathGlob, SandboxCapability, SchemaName, SchemaPattern,
};
use url::Url;
use uuid::Uuid;

use crate::error::{VoiceError, VoiceResult};
use crate::satellite::{AudioClip, AudioClipStore};
use crate::schemas::{
    sanitize_text, voice_transcript, voice_transcript_retained, voice_transcript_retained_schema,
    voice_transcript_schema, voice_wake, voice_wake_schema, RetainedVoiceTranscript, SpeakerClaim,
    VoiceTranscript, VoiceWake, MAX_LANGUAGE_LEN, MAX_TRANSCRIPT_CHARS,
};

/// Adapter name, and therefore the suffix of this adapter's `/adapters/<name>` principal.
pub const STT_ADAPTER_NAME: &str = "totem-adapter-voice-stt";

/// Default wall-clock budget for one `transcribe()` call.
pub const DEFAULT_STT_TIMEOUT: Duration = Duration::from_secs(15);

/// Hard upper bound on [`SttConfig::timeout`], so a misconfigured adapter cannot pin a task
/// forever while holding an audio clip.
pub const MAX_STT_TIMEOUT: Duration = Duration::from_secs(120);

/// Hard upper bound on the audio bytes handed to a backend (16 MiB). A clip larger than this
/// is refused rather than encoded, so a hostile or broken satellite cannot make this process
/// allocate an unbounded request body.
pub const MAX_STT_AUDIO_BYTES: usize = 16 * 1024 * 1024;

/// Maximum response body accepted from a speech server (1 MiB). Enforced through
/// [`HttpClientConfig::max_response_bytes`], which fails the read instead of buffering more.
pub const MAX_STT_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum length of a configured speech-server endpoint URL.
pub const MAX_STT_ENDPOINT_LEN: usize = 2_048;

/// Maximum length of a configured model name sent to the speech server.
pub const MAX_STT_MODEL_LEN: usize = 64;

/// Maximum length of the `kind` field of a clip, which is echoed to the speech server.
pub const MAX_STT_KIND_LEN: usize = 32;

/// Maximum accepted clip sample rate. A rate above this is a broken or hostile capture, not a
/// format a local speech server can decode.
pub const MAX_STT_SAMPLE_RATE_HZ: u32 = 192_000;

/// Maximum accepted clip channel count.
pub const MAX_STT_CHANNELS: u8 = 8;

/// Maximum length of `owned_prefix` and `subscribe_glob` in [`SttConfig`].
pub const MAX_STT_PATH_LEN: usize = 256;

/// Capacity of the `voice.wake@1` observer route. Bounded per invariant 4: a route that falls
/// behind is marked lagged rather than growing without limit.
pub const STT_WAKE_QUEUE_CAPACITY: usize = 64;

/// Maximum number of per-clip texts [`MockSttBackend`] retains.
pub const MAX_MOCK_CLIP_TEXTS: usize = 256;

/// Maximum length of a text [`MockSttBackend`] will retain. Deliberately larger than
/// [`MAX_TRANSCRIPT_CHARS`] so a test can exercise the bound rejection.
pub const MAX_MOCK_TEXT_CHARS: usize = 16_384;

/// One transcription result, before it is combined with the wake's speaker claim.
///
/// This type never crosses the bus: it is the private output of a backend. `confidence` and
/// `language` are optional because a backend may not report them; both are validated before a
/// [`VoiceTranscript`] is built.
#[derive(Debug, Clone, PartialEq)]
pub struct TranscriptResult {
    /// Sanitized transcript text, at most [`MAX_TRANSCRIPT_CHARS`] characters.
    pub text: String,
    /// Backend-reported confidence in `0.0..=1.0`, when the backend reports one.
    pub confidence: Option<f64>,
    /// Backend-reported language tag, when the backend reports one.
    pub language: Option<String>,
    /// Speaker claim reported by the backend, when it reports one. It can only ever lower the
    /// trust the wake carried; see [`combine_speaker`].
    pub speaker: Option<SpeakerClaim>,
}

/// Pluggable speech-to-text backend.
///
/// A backend receives the captured clip **in process**: the bytes are already in this
/// process's memory and never travel on the bus (invariant 10).
#[async_trait]
pub trait SttBackend: Send + Sync + 'static {
    /// Short stable backend name, e.g. `"mock"` or `"whisper-http"`. Never contains a
    /// credential, and is safe to log.
    fn name(&self) -> &'static str;

    /// Transcribes one captured clip. The clip's bytes are already in process; they never
    /// travel on the bus.
    async fn transcribe(&self, clip: &AudioClip) -> VoiceResult<TranscriptResult>;
}

/// Deterministic in-process backend for tests and offline development.
///
/// Per-clip texts, a default text and an optional speaker claim are fixed at construction, so
/// the same clip always produces the same transcript. [`MockSttBackend::fail_next`] arms a
/// single failure, and [`MockSttBackend::calls`] counts invocations.
pub struct MockSttBackend {
    per_clip: BTreeMap<Uuid, String>,
    default_text: String,
    speaker: Option<SpeakerClaim>,
    fail_next: AtomicBool,
    calls: AtomicU64,
}

impl MockSttBackend {
    /// Creates a backend with no per-clip text, an empty default text and no speaker claim.
    pub fn new() -> Self {
        Self {
            per_clip: BTreeMap::new(),
            default_text: String::new(),
            speaker: None,
            fail_next: AtomicBool::new(false),
            calls: AtomicU64::new(0),
        }
    }

    /// Sets the deterministic text returned for `handle_id`.
    ///
    /// At most [`MAX_MOCK_CLIP_TEXTS`] per-clip texts are retained, and each is at most
    /// [`MAX_MOCK_TEXT_CHARS`] characters. A text or entry beyond those caps is not stored and
    /// a warning is logged; the default text is used for that clip instead.
    pub fn with_text_for(self, handle_id: Uuid, text: impl Into<String>) -> Self {
        let mut this = self;
        let text = text.into();
        if text.chars().count() > MAX_MOCK_TEXT_CHARS {
            tracing::warn!(
                backend = "mock",
                "mock transcript text exceeds the mock cap and was not stored"
            );
            return this;
        }
        if !this.per_clip.contains_key(&handle_id) && this.per_clip.len() >= MAX_MOCK_CLIP_TEXTS {
            tracing::warn!(
                backend = "mock",
                "mock per-clip text table is full; the entry was not stored"
            );
            return this;
        }
        this.per_clip.insert(handle_id, text);
        this
    }

    /// Sets the text used when no per-clip text is set.
    ///
    /// A text longer than [`MAX_MOCK_TEXT_CHARS`] characters is not stored; a warning is
    /// logged and the previous default is kept.
    pub fn with_default_text(self, text: impl Into<String>) -> Self {
        let mut this = self;
        let text = text.into();
        if text.chars().count() > MAX_MOCK_TEXT_CHARS {
            tracing::warn!(
                backend = "mock",
                "mock default text exceeds the mock cap and was not stored"
            );
            return this;
        }
        this.default_text = text;
        this
    }

    /// Sets the speaker claim this backend reports on every result.
    pub fn with_speaker(self, speaker: SpeakerClaim) -> Self {
        let mut this = self;
        this.speaker = Some(speaker);
        this
    }

    /// Arms the backend so the next `transcribe()` call returns
    /// [`VoiceError::Backend`] exactly once.
    pub fn fail_next(&self) {
        self.fail_next.store(true, Ordering::SeqCst);
    }

    /// Number of `transcribe()` calls made so far, including the ones that failed.
    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }
}

impl Default for MockSttBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MockSttBackend {
    /// Prints counts and flags only: a configured transcript is conversation text and is
    /// never rendered by `Debug`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockSttBackend")
            .field("name", &self.name())
            .field("per_clip_texts", &self.per_clip.len())
            .field("has_default_text", &!self.default_text.is_empty())
            .field("reports_speaker", &self.speaker.is_some())
            .field("fail_next_armed", &self.fail_next.load(Ordering::Relaxed))
            .field("calls", &self.calls.load(Ordering::Relaxed))
            .finish()
    }
}

#[async_trait]
impl SttBackend for MockSttBackend {
    fn name(&self) -> &'static str {
        "mock"
    }

    async fn transcribe(&self, clip: &AudioClip) -> VoiceResult<TranscriptResult> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(VoiceError::Backend {
                backend: self.name().to_string(),
                message: "mock backend was armed to fail".to_string(),
            });
        }

        let raw = self
            .per_clip
            .get(&clip.handle_id)
            .cloned()
            .unwrap_or_else(|| self.default_text.clone());

        // Bound first, then sanitize: a mock must never emit text a real backend could not.
        if raw.chars().count() > MAX_TRANSCRIPT_CHARS {
            return Err(VoiceError::InvalidPayload(format!(
                "mock transcript text exceeds {MAX_TRANSCRIPT_CHARS} characters"
            )));
        }
        let text = sanitize_text(raw.as_str(), MAX_TRANSCRIPT_CHARS).map_err(|_| {
            VoiceError::InvalidPayload(
                "mock transcript text was rejected by the transcript sanitizer".to_string(),
            )
        })?;

        Ok(TranscriptResult {
            text,
            confidence: None,
            language: None,
            speaker: self.speaker.clone(),
        })
    }
}

/// Request body of Totem's own local speech-server contract.
#[derive(Serialize)]
struct SpeechRequest<'a> {
    audio_base64: &'a str,
    kind: &'a str,
    sample_rate_hz: u32,
    channels: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    language: Option<&'a str>,
}

/// Response body of Totem's own local speech-server contract.
#[derive(Deserialize)]
struct SpeechResponse {
    text: String,
    #[serde(default)]
    confidence: Option<f64>,
    #[serde(default)]
    language: Option<String>,
}

/// Speech-to-text over HTTP against a **locally hosted** speech server.
///
/// The wire contract is Totem's own small JSON contract (see the module docs): it is not a copy
/// of any vendor API and compatibility with any vendor API is **not** claimed. The name refers
/// to the open-source Whisper speech-recognition project
/// ([openai/whisper](https://github.com/openai/whisper)) only to say which kind of local model
/// this backend is meant to sit in front of. The endpoint is validated once at construction and
/// its origin is the only part ever logged.
pub struct WhisperHttpBackend {
    client: HttpClient,
    endpoint: Url,
    model: Option<String>,
    language: Option<String>,
    max_audio_bytes: usize,
}

impl WhisperHttpBackend {
    /// Builds a backend for `endpoint` under `egress`.
    ///
    /// Rejects an endpoint whose scheme is not `http`/`https`, an endpoint without a host, an
    /// endpoint with embedded credentials (`user` or `password`), and an endpoint longer than
    /// [`MAX_STT_ENDPOINT_LEN`]. The response body is capped at [`MAX_STT_RESPONSE_BYTES`].
    pub fn new(endpoint: Url, egress: EgressPolicy) -> VoiceResult<Self> {
        if endpoint.scheme() != "http" && endpoint.scheme() != "https" {
            return Err(VoiceError::InvalidConfig(
                "speech endpoint scheme must be http or https".to_string(),
            ));
        }
        if endpoint.host_str().is_none() {
            return Err(VoiceError::InvalidConfig(
                "speech endpoint is missing a host".to_string(),
            ));
        }
        if !endpoint.username().is_empty() || endpoint.password().is_some() {
            return Err(VoiceError::InvalidConfig(
                "speech endpoint must not embed credentials; inject them through the egress \
                 boundary instead"
                    .to_string(),
            ));
        }
        if endpoint.as_str().chars().count() > MAX_STT_ENDPOINT_LEN {
            return Err(VoiceError::InvalidConfig(format!(
                "speech endpoint must be at most {MAX_STT_ENDPOINT_LEN} characters"
            )));
        }

        let config = HttpClientConfig::new(egress).max_response_bytes(MAX_STT_RESPONSE_BYTES);
        let client = HttpClient::new(config).map_err(VoiceError::Sdk)?;

        Ok(Self {
            client,
            endpoint,
            model: None,
            language: None,
            max_audio_bytes: MAX_STT_AUDIO_BYTES,
        })
    }

    /// Sets the model name sent with every request.
    ///
    /// The name is validated on every call, not here: an invalid name makes `transcribe()`
    /// return [`VoiceError::Backend`] rather than silently sending a truncated value.
    pub fn with_model(self, model: impl Into<String>) -> Self {
        let mut this = self;
        this.model = Some(model.into());
        this
    }

    /// Sets the language hint sent with every request.
    ///
    /// The tag is validated on every call, not here: an invalid tag makes `transcribe()`
    /// return [`VoiceError::Backend`] rather than silently sending a truncated value.
    pub fn with_language(self, language: impl Into<String>) -> Self {
        let mut this = self;
        this.language = Some(language.into());
        this
    }

    /// Returns `scheme://host:port` for this endpoint, and nothing else.
    ///
    /// Safe to log: it never contains the path, the query string or any credential.
    pub fn endpoint_origin(&self) -> String {
        let host = self.endpoint.host_str().unwrap_or_default();
        let host_part = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        match self.endpoint.port_or_known_default() {
            Some(port) => format!("{}://{host_part}:{port}", self.endpoint.scheme()),
            None => format!("{}://{host_part}", self.endpoint.scheme()),
        }
    }
}

impl fmt::Debug for WhisperHttpBackend {
    /// Prints the endpoint origin and whether hints are set. The endpoint path and query are
    /// never printed, and no credential is ever held by this type.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WhisperHttpBackend")
            .field("name", &self.name())
            .field("endpoint_origin", &self.endpoint_origin())
            .field("has_model", &self.model.is_some())
            .field("has_language", &self.language.is_some())
            .field("max_audio_bytes", &self.max_audio_bytes)
            .finish()
    }
}

#[async_trait]
impl SttBackend for WhisperHttpBackend {
    fn name(&self) -> &'static str {
        "whisper-http"
    }

    async fn transcribe(&self, clip: &AudioClip) -> VoiceResult<TranscriptResult> {
        if clip.bytes.len() > self.max_audio_bytes {
            return Err(VoiceError::InvalidPayload(format!(
                "audio clip of {} bytes exceeds the {}-byte transcription limit",
                clip.bytes.len(),
                self.max_audio_bytes
            )));
        }
        if !is_valid_clip_kind(clip.kind.as_str()) {
            return Err(VoiceError::InvalidPayload(
                "audio clip kind is not a short ASCII token".to_string(),
            ));
        }
        if clip.sample_rate_hz == 0 || clip.sample_rate_hz > MAX_STT_SAMPLE_RATE_HZ {
            return Err(VoiceError::InvalidPayload(
                "audio clip sample rate is outside the supported range".to_string(),
            ));
        }
        if clip.channels == 0 || clip.channels > MAX_STT_CHANNELS {
            return Err(VoiceError::InvalidPayload(
                "audio clip channel count is outside the supported range".to_string(),
            ));
        }

        let model = match self.model.as_deref() {
            None => None,
            Some(raw) if is_valid_model_name(raw) => Some(raw),
            Some(_) => {
                return Err(VoiceError::Backend {
                    backend: self.name().to_string(),
                    message: "configured model name is not a short ASCII token".to_string(),
                })
            }
        };
        let language = match self.language.as_deref() {
            None => None,
            Some(raw) if is_valid_language_tag(raw) => Some(raw),
            Some(_) => {
                return Err(VoiceError::Backend {
                    backend: self.name().to_string(),
                    message: "configured language tag is not in the [a-zA-Z_-] allowlist"
                        .to_string(),
                })
            }
        };

        let audio_base64 = BASE64_STANDARD.encode(clip.bytes.as_slice());
        let request = SpeechRequest {
            audio_base64: audio_base64.as_str(),
            kind: clip.kind.as_str(),
            sample_rate_hz: clip.sample_rate_hz,
            channels: clip.channels,
            model,
            language,
        };

        let response: SpeechResponse = self
            .client
            .post_json(self.endpoint.as_str(), &request)
            .await
            .map_err(|err| backend_error(self.name(), &err))?;

        // Never echo the returned text into an error: it is conversation content.
        let text = sanitize_text(response.text.as_str(), MAX_TRANSCRIPT_CHARS).map_err(|_| {
            VoiceError::Backend {
                backend: self.name().to_string(),
                message: "speech server returned text rejected by the transcript sanitizer"
                    .to_string(),
            }
        })?;

        let confidence = match response.confidence {
            None => None,
            Some(value) if is_valid_confidence(value) => Some(value),
            Some(_) => {
                return Err(VoiceError::Backend {
                    backend: self.name().to_string(),
                    message: "speech server returned a confidence outside 0.0..=1.0".to_string(),
                })
            }
        };

        let language = match response.language {
            None => None,
            Some(tag) if is_valid_language_tag(tag.as_str()) => Some(tag),
            Some(_) => {
                return Err(VoiceError::Backend {
                    backend: self.name().to_string(),
                    message: "speech server returned a language tag outside the [a-zA-Z_-] \
                              allowlist"
                        .to_string(),
                })
            }
        };

        Ok(TranscriptResult {
            text,
            confidence,
            language,
            // The HTTP contract carries no speaker field, so this backend never claims one and
            // the wake's claim stands unchanged.
            speaker: None,
        })
    }
}

/// Returns `true` when `raw` is a short ASCII token safe to echo to a speech server.
fn is_valid_clip_kind(raw: &str) -> bool {
    let len = raw.chars().count();
    (1..=MAX_STT_KIND_LEN).contains(&len)
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Returns `true` when `raw` is a short ASCII model name.
fn is_valid_model_name(raw: &str) -> bool {
    let len = raw.chars().count();
    (1..=MAX_STT_MODEL_LEN).contains(&len)
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Returns `true` when `raw` is a language tag in the `[a-zA-Z_-]` allowlist and at most
/// [`MAX_LANGUAGE_LEN`] characters.
fn is_valid_language_tag(raw: &str) -> bool {
    let len = raw.chars().count();
    (1..=MAX_LANGUAGE_LEN).contains(&len)
        && raw
            .chars()
            .all(|c| c.is_ascii_alphabetic() || matches!(c, '-' | '_'))
}

/// Returns `true` when `value` is a finite confidence in `0.0..=1.0`.
fn is_valid_confidence(value: f64) -> bool {
    value.is_finite() && (0.0..=1.0).contains(&value)
}

/// Maps a transport, status or shape failure to [`VoiceError::Backend`] without ever carrying
/// the endpoint URL, its query string, a response body preview or a credential into the
/// message.
fn backend_error(backend: &'static str, err: &SdkError) -> VoiceError {
    let message = match err {
        SdkError::HttpStatus { status, .. } => {
            format!("speech server returned HTTP status {status}")
        }
        SdkError::Timeout(_) => "speech server request timed out".to_string(),
        SdkError::PayloadTooLarge { limit, .. } => {
            format!("speech server response exceeded {limit} bytes")
        }
        SdkError::EgressDenied(_) => {
            "outbound egress to the speech server was denied".to_string()
        }
        SdkError::Json(_) => {
            "speech server returned a body that is not a valid transcript object".to_string()
        }
        other => format!("speech server transport error ({})", other.error_code()),
    };
    VoiceError::Backend {
        backend: backend.to_string(),
        message,
    }
}

/// Combines the wake's speaker claim with the backend's, and can only ever lower trust.
///
/// - Backend reports no claim: the wake's claim is used unchanged.
/// - Backend reports a claim: the stricter of the two is used, so a backend that answers
///   `Verified` can never upgrade a wake that carried [`SpeakerClaim::unverified`].
///
/// The wake always carries a claim, so "neither reported" is unreachable here; the result is
/// then simply the wake's own claim, which is unverified by default.
pub fn combine_speaker(wake: &SpeakerClaim, backend: Option<&SpeakerClaim>) -> SpeakerClaim {
    match backend {
        None => wake.clone(),
        Some(claim) => wake.stricter(claim),
    }
}

/// Configuration of the speech-to-text adapter.
#[derive(Debug, Clone, PartialEq)]
pub struct SttConfig {
    /// Prefix this adapter owns. It mounts no things, so this only scopes the adapter's
    /// own-prefix grants.
    pub owned_prefix: String,
    /// Path glob where `voice.wake@1` is observed, for example `/home/**`.
    pub subscribe_glob: String,
    /// When `true`, also register and emit the non-ephemeral `voice.transcript.retained@1`
    /// schema. Defaults to `false`: transcripts are ephemeral.
    pub retain_transcripts: bool,
    /// Wall-clock budget for one `transcribe()` call.
    pub timeout: Duration,
    /// Declared sandbox egress. Defaults to loopback only, so a local speech server works and
    /// nothing leaves the machine.
    pub egress: EgressRule,
}

impl SttConfig {
    /// Builds a validated config with transcripts ephemeral, [`DEFAULT_STT_TIMEOUT`] and
    /// loopback-only egress.
    pub fn new(owned_prefix: impl Into<String>, subscribe_glob: impl Into<String>) -> VoiceResult<Self> {
        let config = Self {
            owned_prefix: owned_prefix.into(),
            subscribe_glob: subscribe_glob.into(),
            retain_transcripts: false,
            timeout: DEFAULT_STT_TIMEOUT,
            egress: EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()],
            },
        };
        config.validate()?;
        Ok(config)
    }

    /// Opts in to (or back out of) emitting the separately granted retained transcript.
    pub fn with_retained_transcripts(self, retain: bool) -> Self {
        let mut this = self;
        this.retain_transcripts = retain;
        this
    }

    /// Sets the per-clip transcription timeout, rejecting zero and anything above
    /// [`MAX_STT_TIMEOUT`].
    pub fn with_timeout(self, timeout: Duration) -> VoiceResult<Self> {
        validate_timeout(timeout)?;
        let mut this = self;
        this.timeout = timeout;
        Ok(this)
    }

    /// Replaces the declared sandbox egress rule. The rule is validated by [`Self::validate`].
    pub fn with_egress(self, egress: EgressRule) -> Self {
        let mut this = self;
        this.egress = egress;
        this
    }

    /// Validates paths, length caps, timeout and egress.
    ///
    /// The root path is rejected as `owned_prefix`: owning `/` would silently widen every
    /// own-prefix grant to the whole tree.
    pub fn validate(&self) -> VoiceResult<()> {
        if self.owned_prefix.chars().count() > MAX_STT_PATH_LEN {
            return Err(VoiceError::InvalidConfig(format!(
                "owned_prefix must be at most {MAX_STT_PATH_LEN} characters"
            )));
        }
        if self.subscribe_glob.chars().count() > MAX_STT_PATH_LEN {
            return Err(VoiceError::InvalidConfig(format!(
                "subscribe_glob must be at most {MAX_STT_PATH_LEN} characters"
            )));
        }

        let owned = Path::new(self.owned_prefix.as_str()).map_err(|err| {
            VoiceError::InvalidConfig(format!("owned_prefix is not a valid path: {err}"))
        })?;
        if owned.segments().is_empty() {
            return Err(VoiceError::InvalidConfig(
                "owned_prefix must name at least one segment".to_string(),
            ));
        }
        PathGlob::new(self.subscribe_glob.as_str()).map_err(|err| {
            VoiceError::InvalidConfig(format!("subscribe_glob is not a valid path glob: {err}"))
        })?;

        validate_timeout(self.timeout)?;

        validate_sandbox_capabilities(&[SandboxCapability::Egress(self.egress.clone())]).map_err(
            |err| VoiceError::InvalidConfig(format!("egress rule is not permitted: {err}")),
        )?;

        Ok(())
    }
}

/// Rejects a zero or over-long timeout.
fn validate_timeout(timeout: Duration) -> VoiceResult<()> {
    if timeout.is_zero() {
        return Err(VoiceError::InvalidConfig(
            "timeout must be greater than zero".to_string(),
        ));
    }
    if timeout > MAX_STT_TIMEOUT {
        return Err(VoiceError::InvalidConfig(format!(
            "timeout must not exceed {MAX_STT_TIMEOUT:?}"
        )));
    }
    Ok(())
}

/// Shared state of the running speech-to-text adapter.
pub struct SttState {
    /// Backend every clip is transcribed with.
    pub backend: Arc<dyn SttBackend>,
    /// In-process clip store the wake's audio handle is redeemed against.
    pub clips: Arc<AudioClipStore>,
    /// Validated configuration.
    pub config: SttConfig,
}

/// The speech-to-text adapter: wake events in, transcript facts out.
pub struct SttAdapter {
    config: SttConfig,
    backend: Arc<dyn SttBackend>,
    clips: Arc<AudioClipStore>,
}

impl SttAdapter {
    /// Builds an adapter after validating `config`.
    pub fn new(
        config: SttConfig,
        backend: Arc<dyn SttBackend>,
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
    pub fn config(&self) -> &SttConfig {
        &self.config
    }

    /// Builds the runnable [`AdapterApp`].
    ///
    /// Mounts this adapter's **own** Thing at `owned_prefix` and emits `voice.transcript@1`
    /// (and, only when [`SttConfig::retain_transcripts`] is `true`, `voice.transcript.retained@1`)
    /// on it. Invariant 1 (the owner-fact rule) forbids emitting a `Fact` on a Thing owned by
    /// another principal, so a transcript is never written onto the satellite's Thing: the waking
    /// satellite travels in [`VoiceTranscript::satellite_path`] instead.
    ///
    /// Declares a `Receive` grant for `voice.wake@1` and an `Emit` grant for
    /// `voice.transcript@1` on `subscribe_glob`, plus the retained schema's `Emit` grant only
    /// when [`SttConfig::retain_transcripts`] is `true`. Only the schemas this adapter speaks are
    /// registered: `voice.wake@1` (parsed) and `voice.transcript@1` (emitted), plus
    /// `voice.transcript.retained@1` inside the retain branch and nowhere else.
    pub fn build(self) -> VoiceResult<AdapterApp<SttState>> {
        self.config.validate()?;
        let SttAdapter {
            config,
            backend,
            clips,
        } = self;

        let subscribe_glob = config.subscribe_glob.clone();
        let owned_prefix = config.owned_prefix.clone();
        let egress = config.egress.clone();
        let retain = config.retain_transcripts;

        let state = SttState {
            backend,
            clips,
            config,
        };

        let mut emitted = vec![voice_transcript()];
        if retain {
            emitted.push(voice_transcript_retained());
        }

        let mut builder = AdapterApp::builder(STT_ADAPTER_NAME, owned_prefix.as_str())
            .map_err(VoiceError::Sdk)?
            .egress(egress)
            .register_schema(voice_wake_schema())
            .register_schema(voice_transcript_schema())
            .allow_receive(
                subscribe_glob.as_str(),
                SchemaPattern::Exact(voice_wake()),
            )
            .map_err(VoiceError::Sdk)?
            .allow_emit(
                subscribe_glob.as_str(),
                SchemaPattern::Exact(voice_transcript()),
            )
            .map_err(VoiceError::Sdk)?
            .mount_thing(owned_prefix.as_str(), emitted, Vec::new())
            .map_err(VoiceError::Sdk)?;

        if retain {
            builder = builder
                .register_schema(voice_transcript_retained_schema())
                .allow_emit(
                    subscribe_glob.as_str(),
                    SchemaPattern::Exact(voice_transcript_retained()),
                )
                .map_err(VoiceError::Sdk)?;
        }

        builder
            .with_state(state)
            .on_run(run_stt_loop)
            .build()
            .map_err(VoiceError::Sdk)
    }
}

/// Background task: observe `voice.wake@1`, transcribe, emit `voice.transcript@1`.
///
/// Every await is raced against shutdown, so a stop never waits for a slow backend. Each
/// delivery is acknowledged, including the ones that are skipped: redelivering a wake whose
/// clip is already gone would loop forever.
async fn run_stt_loop(rt: AdapterRuntime<SttState>) -> SdkResult<()> {
    let subscribe_glob = rt.state().config.subscribe_glob.clone();
    let subscription = rt.subscribe_observer(
        subscribe_glob,
        SchemaPattern::Exact(voice_wake()),
        DeliveryClass::Reliable {
            capacity: STT_WAKE_QUEUE_CAPACITY,
        },
    )?;
    let mut shutdown = rt.shutdown();

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }

        let delivery = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            maybe_delivery = subscription.recv() => {
                let Some(delivery) = maybe_delivery else {
                    return Ok(());
                };
                delivery
            }
        };

        let Delivery { event, ack } = delivery;
        tokio::select! {
            changed = shutdown.changed() => {
                if let Some(ack) = ack {
                    ack.ack();
                }
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            () = transcribe_and_emit(&rt, &event) => {
                if let Some(ack) = ack {
                    ack.ack();
                }
            }
        }
    }
}

/// Redeems one wake's clip, transcribes it and emits the transcript facts.
///
/// Every failure is logged and skipped; nothing here can panic and no audio byte or transcript
/// text is logged.
async fn transcribe_and_emit(rt: &AdapterRuntime<SttState>, wake_event: &Event) {
    let state = rt.state();

    // The deserialiser error is deliberately not formatted into the log: for a `from_value` failure
    // it can quote a fragment of the untrusted payload, which is exactly the wake data that must
    // never be logged.
    let wake: VoiceWake = match serde_json::from_value(wake_event.payload.clone()) {
        Ok(wake) => wake,
        Err(_) => {
            tracing::warn!(
                path = %wake_event.path,
                "voice.wake@1 payload did not match the schema; skipping"
            );
            return;
        }
    };
    if let Err(err) = wake.validate() {
        tracing::warn!(
            path = %wake_event.path,
            error = %err,
            "voice.wake@1 payload failed validation; skipping"
        );
        return;
    }

    // A missing or expired clip is never transcribed: there is nothing to transcribe.
    let Some(clip) = state.clips.take(wake.audio.handle_id) else {
        tracing::warn!(
            path = %wake_event.path,
            "no audio clip for this wake handle (missing or expired); skipping"
        );
        return;
    };
    if clip.bytes.len() > MAX_STT_AUDIO_BYTES {
        tracing::warn!(
            path = %wake_event.path,
            bytes = clip.bytes.len(),
            "audio clip exceeds the transcription limit; skipping"
        );
        return;
    }

    let transcribed =
        tokio::time::timeout(state.config.timeout, state.backend.transcribe(&clip)).await;
    let result = match transcribed {
        Ok(Ok(result)) => result,
        Ok(Err(err)) => {
            tracing::warn!(
                path = %wake_event.path,
                backend = state.backend.name(),
                error = %err,
                "speech-to-text backend failed; skipping"
            );
            return;
        }
        Err(_elapsed) => {
            tracing::warn!(
                path = %wake_event.path,
                backend = state.backend.name(),
                "speech-to-text backend timed out; skipping"
            );
            return;
        }
    };

    let text = match sanitize_text(result.text.as_str(), MAX_TRANSCRIPT_CHARS) {
        Ok(text) => text,
        Err(_) => {
            tracing::warn!(
                path = %wake_event.path,
                "transcript text was rejected by the sanitizer; skipping"
            );
            return;
        }
    };

    let speaker = combine_speaker(&wake.speaker, result.speaker.as_ref());
    let transcript = VoiceTranscript {
        wake_id: wake.wake_id,
        // The transcript is emitted on this adapter's own Thing, so the waking satellite travels
        // as data: it is the path the wake itself was emitted on.
        satellite_path: wake_event.path.as_str().to_string(),
        text,
        confidence: result.confidence,
        language: result.language,
        speaker,
        audio_handle_id: wake.audio.handle_id,
        transcribed_at: monotonic_utc_now(),
    };
    if let Err(err) = transcript.validate() {
        tracing::warn!(
            path = %wake_event.path,
            error = %err,
            "transcript failed validation; skipping"
        );
        return;
    }

    emit_transcripts(rt, wake_event, transcript);
}

/// Emits the ephemeral transcript, and the retained copy only when retention is opted in.
///
/// Both are emitted on this adapter's **own** Thing: Invariant 1 (the owner-fact rule) forbids a
/// `Fact` on a Thing owned by another principal, so nothing is ever written onto the satellite's
/// Thing.
fn emit_transcripts(rt: &AdapterRuntime<SttState>, wake_event: &Event, transcript: VoiceTranscript) {
    let Some(thing) = own_thing(rt) else {
        tracing::warn!(
            path = %wake_event.path,
            "this adapter's own transcript Thing is not mounted; skipping"
        );
        return;
    };

    let ephemeral = match serde_json::to_value(&transcript) {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(
                path = %wake_event.path,
                error = %err,
                "transcript could not be serialized; skipping"
            );
            return;
        }
    };
    emit_derived(&thing, wake_event, voice_transcript(), ephemeral);

    if rt.state().config.retain_transcripts {
        let retained = RetainedVoiceTranscript { transcript };
        match serde_json::to_value(&retained) {
            Ok(value) => emit_derived(&thing, wake_event, voice_transcript_retained(), value),
            Err(err) => {
                tracing::warn!(
                    path = %wake_event.path,
                    error = %err,
                    "retained transcript could not be serialized; skipping"
                );
            }
        }
    }
}

/// This adapter's own mounted Thing, the only Thing it may emit `Fact`s on.
fn own_thing(rt: &AdapterRuntime<SttState>) -> Option<ThingHandle> {
    rt.thing(rt.state().config.owned_prefix.as_str())
}

/// Emits one fact on this adapter's own Thing, causally derived from the wake event.
///
/// Deriving keeps the wake's `trace_id`, hop budget and monotonic provenance, so taint
/// inherited from an untrusted satellite survives into the transcript (invariants 2 and 9).
fn emit_derived(
    thing: &ThingHandle,
    wake_event: &Event,
    schema: SchemaName,
    payload: serde_json::Value,
) {
    if let Err(err) = thing.emit_caused_by(wake_event, schema, payload) {
        tracing::warn!(
            path = %wake_event.path,
            error = %err,
            "failed to emit transcript event"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schemas::SpeakerTrust;

    fn clip(handle_id: Uuid) -> AudioClip {
        AudioClip {
            handle_id,
            bytes: Arc::new(vec![0u8; 32]),
            kind: "pcm_s16le".to_string(),
            sample_rate_hz: 16_000,
            channels: 1,
            expires_at: monotonic_utc_now(),
        }
    }

    fn verified_claim() -> SpeakerClaim {
        SpeakerClaim {
            claimed_principal: Some("/principals/person_1".to_string()),
            trust: SpeakerTrust::Verified,
            confidence: Some(0.9),
        }
    }

    #[tokio::test]
    async fn mock_backend_is_deterministic_per_clip() {
        let first = Uuid::now_v7();
        let second = Uuid::now_v7();
        let backend = MockSttBackend::new()
            .with_text_for(first, "turn off the kitchen lights")
            .with_text_for(second, "is the garage open")
            .with_default_text("fallback text");

        let a1 = backend.transcribe(&clip(first)).await.expect("first clip");
        let a2 = backend.transcribe(&clip(first)).await.expect("first clip again");
        let b1 = backend
            .transcribe(&clip(second))
            .await
            .expect("second clip");
        let c1 = backend
            .transcribe(&clip(Uuid::now_v7()))
            .await
            .expect("unknown clip");

        assert_eq!(a1, a2, "the same clip must transcribe identically");
        assert_eq!(a1.text, "turn off the kitchen lights");
        assert_eq!(b1.text, "is the garage open");
        assert_eq!(c1.text, "fallback text");
        assert_eq!(backend.calls(), 4);
    }

    #[tokio::test]
    async fn mock_backend_fail_next_fails_exactly_once() {
        let handle = Uuid::now_v7();
        let backend = MockSttBackend::new().with_default_text("hello");
        backend.fail_next();

        let first = backend.transcribe(&clip(handle)).await;
        assert!(
            matches!(first, Err(VoiceError::Backend { .. })),
            "an armed mock must fail once"
        );

        let second = backend
            .transcribe(&clip(handle))
            .await
            .expect("the mock recovers after one failure");
        assert_eq!(second.text, "hello");
        assert_eq!(backend.calls(), 2);
    }

    #[tokio::test]
    async fn mock_backend_rejects_text_over_the_transcript_bound() {
        let backend = MockSttBackend::new().with_default_text("a".repeat(MAX_TRANSCRIPT_CHARS + 1));
        let err = backend
            .transcribe(&clip(Uuid::now_v7()))
            .await
            .expect_err("over-long text must be refused, never truncated");
        assert!(matches!(err, VoiceError::InvalidPayload(_)));
    }

    #[tokio::test]
    async fn mock_backend_sanitizes_and_reports_the_configured_speaker() {
        let backend = MockSttBackend::new()
            .with_default_text("set bedroom to 50 percent")
            .with_speaker(SpeakerClaim::unverified());
        let result = backend
            .transcribe(&clip(Uuid::now_v7()))
            .await
            .expect("plain ascii text survives sanitization");
        assert_eq!(result.text, "set bedroom to 50 percent");
        assert_eq!(result.speaker, Some(SpeakerClaim::unverified()));
        assert_eq!(result.confidence, None);
        assert_eq!(result.language, None);
    }

    #[test]
    fn mock_backend_caps_its_per_clip_table() {
        let mut backend = MockSttBackend::new().with_default_text("fallback text");
        for _ in 0..(MAX_MOCK_CLIP_TEXTS + 8) {
            backend = backend.with_text_for(Uuid::now_v7(), "x");
        }
        let debug = format!("{backend:?}");
        assert!(
            debug.contains(&format!("per_clip_texts: {MAX_MOCK_CLIP_TEXTS}")),
            "the per-clip table must stay capped: {debug}"
        );
    }

    #[test]
    fn combine_speaker_never_upgrades_trust() {
        let unverified = SpeakerClaim::unverified();
        let verified = verified_claim();

        // Backend reports nothing: the wake's claim stands, unchanged.
        assert_eq!(combine_speaker(&verified, None), verified);
        assert_eq!(combine_speaker(&unverified, None), unverified);
        assert!(!combine_speaker(&unverified, None).is_verified());

        // Both report, wake unverified, backend verified: the stricter claim wins, so a backend
        // can never upgrade an unverified wake.
        let upgraded_attempt = combine_speaker(&unverified, Some(&verified));
        assert!(
            !upgraded_attempt.is_verified(),
            "a backend claim must never upgrade an unverified wake"
        );

        // Both report, wake verified, backend unverified: the stricter claim still wins.
        assert!(
            !combine_speaker(&verified, Some(&unverified)).is_verified(),
            "an unverified backend claim must downgrade a verified wake"
        );

        // Both agree: trust is kept.
        assert!(combine_speaker(&verified, Some(&verified)).is_verified());
    }

    #[test]
    fn stt_config_defaults_are_private_and_local() {
        let config = SttConfig::new("/home/voice", "/home/**").expect("valid config");
        assert!(!config.retain_transcripts, "transcripts are ephemeral by default");
        assert_eq!(config.timeout, DEFAULT_STT_TIMEOUT);
        assert_eq!(
            config.egress,
            EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.1/32".to_string()]
            }
        );
        assert!(config.validate().is_ok());
    }

    #[test]
    fn stt_config_rejects_invalid_paths_and_timeouts() {
        assert!(SttConfig::new("/home/voice", "home/**").is_err(), "glob must be absolute");
        assert!(SttConfig::new("/home/voice", "/home/**/deep").is_err());
        assert!(
            SttConfig::new("/", "/home/**").is_err(),
            "owning the root path would widen every own-prefix grant"
        );
        assert!(SttConfig::new("home/voice", "/home/**").is_err());
        assert!(
            SttConfig::new("/home/voice", "/home/**")
                .expect("valid config")
                .with_timeout(Duration::ZERO)
                .is_err()
        );
        assert!(
            SttConfig::new("/home/voice", "/home/**")
                .expect("valid config")
                .with_timeout(MAX_STT_TIMEOUT + Duration::from_secs(1))
                .is_err()
        );
        let over_long_prefix = format!("/home/{}", "a".repeat(MAX_STT_PATH_LEN));
        assert!(
            SttConfig::new(over_long_prefix, "/home/**").is_err(),
            "a prefix longer than the documented cap must be refused"
        );
    }

    #[test]
    fn stt_config_rejects_non_local_egress() {
        let config = SttConfig::new("/home/voice", "/home/**")
            .expect("valid config")
            .with_egress(EgressRule::LocalOnly {
                cidrs: vec!["203.0.113.0/24".to_string()],
            });
        assert!(
            config.validate().is_err(),
            "a documentation-range CIDR is not a strictly local range"
        );
    }

    #[test]
    fn stt_config_retained_opt_in_is_explicit() {
        let config = SttConfig::new("/home/voice", "/home/**")
            .expect("valid config")
            .with_retained_transcripts(true);
        assert!(config.retain_transcripts);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn whisper_backend_rejects_unsafe_endpoints() {
        let egress = EgressPolicy::local_only(["127.0.0.1/32"]);

        let wrong_scheme = Url::parse("ftp://127.0.0.1:9000/v1/transcribe").expect("parses");
        assert!(matches!(
            WhisperHttpBackend::new(wrong_scheme, egress.clone()),
            Err(VoiceError::InvalidConfig(_))
        ));

        let with_credentials =
            Url::parse("http://user:secret@127.0.0.1:9000/v1/transcribe").expect("parses");
        assert!(
            matches!(
                WhisperHttpBackend::new(with_credentials, egress.clone()),
                Err(VoiceError::InvalidConfig(_))
            ),
            "embedded credentials must be refused"
        );
    }

    #[test]
    fn whisper_backend_origin_never_leaks_path_or_query() {
        let egress = EgressPolicy::local_only(["127.0.0.1/32"]);
        let endpoint = Url::parse("http://127.0.0.1:9000/v1/transcribe?token=abc123").expect("parses");
        let backend =
            WhisperHttpBackend::new(endpoint, egress).expect("valid local endpoint");
        let origin = backend.endpoint_origin();
        assert_eq!(origin, "http://127.0.0.1:9000");
        assert!(!origin.contains("transcribe"));
        assert!(!origin.contains("token"));

        let debug = format!("{backend:?}");
        assert!(!debug.contains("token"), "Debug must not print the query: {debug}");
        assert!(!debug.contains("abc123"));
    }

    #[test]
    fn string_validators_reject_control_and_overlong_input() {
        assert!(is_valid_clip_kind("pcm_s16le"));
        assert!(!is_valid_clip_kind(""));
        assert!(!is_valid_clip_kind("pcm\ns16le"));
        assert!(!is_valid_clip_kind("k".repeat(MAX_STT_KIND_LEN + 1).as_str()));

        assert!(is_valid_language_tag("en-GB"));
        assert!(!is_valid_language_tag(""));
        assert!(!is_valid_language_tag("en/GB"));
        assert!(!is_valid_language_tag("e".repeat(MAX_LANGUAGE_LEN + 1).as_str()));

        assert!(is_valid_model_name("base.en"));
        assert!(!is_valid_model_name("base en"));
        assert!(!is_valid_model_name("m".repeat(MAX_STT_MODEL_LEN + 1).as_str()));

        assert!(is_valid_confidence(0.0));
        assert!(is_valid_confidence(1.0));
        assert!(!is_valid_confidence(1.5));
        assert!(!is_valid_confidence(-0.1));
        assert!(!is_valid_confidence(f64::NAN));
        assert!(!is_valid_confidence(f64::INFINITY));
    }
}
