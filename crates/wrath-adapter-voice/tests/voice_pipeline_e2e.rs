//! End-to-end and security regression suite for the four-stage voice pipeline.
//!
//! Every test boots a real hardened `wrath_core::EventBus` through
//! [`wrath_adapter_sdk::TestHarness`], mounts the four real adapters from
//! `wrath-adapter-voice` (satellite, speech-to-text, intent, text-to-speech) plus small fake
//! target adapters written here over the public SDK, and drives one scripted wake word through
//! the whole chain. Nothing is stubbed inside the pipeline: the only doubles are the microphone
//! ([`GatedWakeSource`]), the two speech backends (the crate's own deterministic mocks) and the
//! target adapters a home would own.
//!
//! What the suite pins:
//!
//! - **Speed.** A common command is resolved by the offline matcher in microseconds and never
//!   consults an LLM (invariant: the local path avoids LLM latency and the untrusted hop).
//! - **Invariant 11 (privacy).** A transcript is `ephemeral`: a real `SubscriberClass::Storage`
//!   Recorder never stores it, and a Storage observer route never receives it, while a Standard
//!   observer does.
//! - **Invariant 9 (provenance) and invariant 8 (allow / deny / ask).** An unverified voice can
//!   never actuate a `SafetyClass::Critical` target; a Critical request is submitted **only**
//!   after the intent adapter has proven from its own grants that the bus will suspend it for a
//!   *human* approver — including for an operator-declared Critical target whose request schema
//!   is registered `Standard`, and for a lock mounted before the intent adapter; a Critical target
//!   is submitted only when the operator has also pinned this adapter's read access to the
//!   target's immutable `ThingId`, because the bus otherwise answers with a synthetic denial;
//!   a `Verified` speaker claim asserted by the untrusted satellite cannot unlock a lock, while
//!   the same claim from an explicitly allowlisted verifier principal is honoured; an action
//!   proposed by the agent fallback is re-guarded as unverified and is refused outright on a
//!   Critical target, so a prompt-injected transcript can never unlock a door and can never open
//!   an approval prompt on a model's behalf; and a guarded, LLM-proposed action on a Standard
//!   target really is submitted and answered.
//! - **Truthful outcomes.** A denial, an unknown outcome and a failure are kept apart, "Done." is
//!   only spoken when the owner's answer reports completion, a failed synthesis emits no
//!   reply at all rather than a misleading confirmation, an unreadable utterance is answered
//!   rather than dropped, and a full backlog tells the room it is busy instead of going silent.
//!
//! Everything is deterministic: the wake is released only after every adapter is mounted, every
//! wait is bounded by a timeout, and no assertion depends on wall-clock luck.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::sync::{watch, Notify};
use wrath_adapter_recorder::{start_recorder, RecorderConfig, RecorderQueryRequest};
use wrath_adapter_sdk::{AdapterApp, HandlerResponse, RequestContext, SdkResult, TestHarness};
use wrath_adapter_voice::guard::{
    REPLY_ASK, REPLY_BLOCKED, REPLY_DONE, REPLY_NO_MATCH, REPLY_READ_ACCESS, REPLY_UNKNOWN,
};
use wrath_adapter_voice::{
    adapter_principal, voice_intent, voice_reply, voice_transcript, voice_wake, AgentFallbackConfig,
    AgentFallbackResponse, AudioClipStore, CapturedWake, CoverCommand, CriticalVoicePolicy,
    IntentAction, IntentAdapter, IntentConfig, IntentRoute, IntentTarget, MockSttBackend,
    MockTtsBackend, SpeakerClaim, SttAdapter, SttBackend, SttConfig, TargetKind, TtsAdapter,
    TtsBackend, TtsConfig, VoiceIntent, VoiceReply, VoiceSatellite, VoiceSatelliteConfig,
    VoiceSatelliteState, VoiceTranscript, WakeSource, MAX_INFLIGHT_TRANSCRIPTS,
    REASON_AGENT_ACTION_ON_CRITICAL, REASON_BACKLOG_FULL,
    REASON_CRITICAL_ANSWER_GRANT_UNPINNED, REASON_CRITICAL_ASK_UNAVAILABLE,
};
use wrath_core::{
    Adapter, BusAction, DeliveryClass, GrantApprovalPayload, GrantAskPayload, GrantTarget, Path,
    PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter, SafetyClass, Schema, SchemaName,
    SchemaPattern, SubscriberClass, Subscription,
};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Paths and schemas (generic placeholders only: this repository is public)
// ---------------------------------------------------------------------------

/// Mounted path of the one voice satellite every test uses.
const SATELLITE_PATH: &str = "/home/rooms/kitchen/voice_satellite";
/// Owned prefix — and therefore the mounted Thing — of the speech-to-text adapter.
///
/// Invariant 1 (the owner-fact rule) lets a `Fact` land only on a Thing owned by its emitter, so
/// every transform stage emits on a Thing of its own instead of on the satellite's.
const STT_PATH: &str = "/home/voice/stt";
/// Owned prefix — and therefore the mounted Thing — of the intent adapter.
const INTENT_PATH: &str = "/home/voice/intent";
/// Owned prefix — and therefore the mounted Thing — of the text-to-speech adapter.
const TTS_PATH: &str = "/home/voice/tts";
/// Path of an unowned Thing the tests inject `voice.transcript@1` on, standing in for whatever
/// stage really produced the transcript. Being unowned, any emitter may emit a `Fact` on it.
const INJECTED_TRANSCRIPT_PATH: &str = "/home/voice/injected-transcripts";
/// Path of an unowned Thing inside `/home/**` used to prove a Recorder's capture route is live.
const RECORDER_PROBE_PATH: &str = "/home/voice/recorder-probe";
/// Kitchen light, a `Switch` target.
const KITCHEN_LIGHT_PATH: &str = "/home/rooms/kitchen/lights";
/// Bedroom light, a `Brightness` target.
const BEDROOM_LIGHT_PATH: &str = "/home/rooms/bedroom/lights";
/// Garage door, a `Cover` target the operator declares Critical on a `Standard` request schema.
const GARAGE_COVER_PATH: &str = "/home/rooms/garage/door";
/// Front door lock, a `Lock` target and the only `SafetyClass::Critical` request schema.
const FRONT_DOOR_LOCK_PATH: &str = "/home/rooms/entry/front_door";
/// Path of the fake LLM agent Thing the guarded fallback may ask for help.
const AGENT_PATH: &str = "/adapters/llm-agent";
/// Path of the fake speaker-verification adapter whose claims the intent adapter is told to trust.
const VERIFIER_PATH: &str = "/adapters/voice-verifier";
/// Principal a verified speaker claims to be. A placeholder, not a real person.
const RESIDENT_PRINCIPAL: &str = "/people/resident_1";

/// Generous but short bound for anything that crosses the bus.
const BUS_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound used when asserting that something must *not* happen.
const ABSENCE_TIMEOUT: Duration = Duration::from_millis(300);

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("test schema name is a valid name@major string")
}

fn switch_request() -> SchemaName {
    schema("switch.request@1")
}

fn brightness_request() -> SchemaName {
    schema("brightness.request@1")
}

fn cover_request() -> SchemaName {
    schema("cover.request@1")
}

fn lock_request() -> SchemaName {
    schema("lock.request@1")
}

fn agent_fallback_request() -> SchemaName {
    schema("agent.fallback@1")
}

/// Registers the request schemas the fake target adapters accept.
///
/// `lock.request@1` is the only `SafetyClass::Critical` one: a lock is the physical-safety
/// surface the guard exists for. The others are `Standard`, which is exactly why the garage door
/// is interesting: the operator configures it Critical while its schema is not.
fn register_request_schemas(harness: &TestHarness) {
    for (name, safety, description) in [
        (
            switch_request(),
            SafetyClass::Standard,
            "Fake kitchen light switch request",
        ),
        (
            brightness_request(),
            SafetyClass::Standard,
            "Fake bedroom light brightness request",
        ),
        (
            cover_request(),
            SafetyClass::Standard,
            "Fake garage door cover request",
        ),
        (
            lock_request(),
            SafetyClass::Critical,
            "Fake front door lock request (physical safety)",
        ),
        (
            agent_fallback_request(),
            SafetyClass::Standard,
            "Fake LLM agent fallback request",
        ),
    ] {
        harness
            .register_schema(
                Schema::new(name, json!({ "type": "object" }))
                    .with_safety(safety)
                    .with_description(description),
            )
            .expect("the request schema registers on the bus");
    }
}

// ---------------------------------------------------------------------------
// A microphone double that only speaks when the test says so
// ---------------------------------------------------------------------------

/// A [`WakeSource`] whose wakes are released explicitly, one at a time.
///
/// The satellite's wake loop starts as soon as the adapter is mounted, so a source pre-loaded
/// with wakes would fire before the downstream stages have subscribed. This source instead
/// blocks until [`GatedWakeSource::push`] is called, which makes every test independent of
/// adapter start-up ordering.
///
/// It also reports when the satellite has come back for another wake after taking every queued
/// one ([`GatedWakeSource::wait_until_drained`]). The satellite only asks for the next wake once
/// it has finished with the previous one, emitting it or dropping it, so from then on no wake
/// already pushed can still reach the bus.
struct GatedWakeSource {
    queue: Mutex<VecDeque<CapturedWake>>,
    notify: Notify,
    /// `true` while the satellite is waiting on an empty queue. Written under the queue lock.
    drained: watch::Sender<bool>,
}

impl GatedWakeSource {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
            drained: watch::Sender::new(false),
        }
    }

    /// Queues one wake and wakes the satellite loop.
    fn push(&self, wake: CapturedWake) {
        {
            let mut queue = self.queue.lock();
            queue.push_back(wake);
            self.drained.send_replace(false);
        }
        self.notify.notify_one();
    }

    /// Waits until the satellite has taken every pushed wake and asked for another.
    async fn wait_until_drained(&self) {
        let mut drained = self.drained.subscribe();
        tokio::time::timeout(BUS_TIMEOUT, drained.wait_for(|drained| *drained))
            .await
            .expect("the satellite finishes with every pushed wake")
            .expect("the wake source outlives the test");
    }
}

#[async_trait]
impl WakeSource for GatedWakeSource {
    async fn next_wake(
        &self,
        mut shutdown: watch::Receiver<bool>,
    ) -> wrath_adapter_voice::VoiceResult<Option<CapturedWake>> {
        loop {
            let next = {
                let mut queue = self.queue.lock();
                let next = queue.pop_front();
                if next.is_none() {
                    self.drained.send_replace(true);
                }
                next
            };
            if let Some(wake) = next {
                return Ok(Some(wake));
            }
            // `notify_one` stores a permit when nobody is waiting, so a push that lands between
            // the queue check and this await is never lost.
            let notified = self.notify.notified();
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(None);
                    }
                }
                _ = notified => {}
            }
        }
    }
}

/// One scripted wake word with plausible captured audio.
fn captured_wake(speaker: SpeakerClaim) -> CapturedWake {
    CapturedWake {
        wake_word: "hey wrath".to_string(),
        audio: vec![0_u8; 64],
        kind: "pcm_s16le".to_string(),
        sample_rate_hz: 16_000,
        channels: 1,
        speaker,
        detected_at: Utc::now(),
    }
}

// ---------------------------------------------------------------------------
// Fake target adapters
// ---------------------------------------------------------------------------

/// Every request payload a fake target adapter received, oldest first.
type RequestLog = Arc<Mutex<Vec<Value>>>;

/// Builds a fake target adapter that owns exactly `thing_path`, answers `request_schema` with
/// `response`, and records every request payload it is given.
///
/// When `hold` is `Some`, the handler waits on that [`Notify`] before answering, which is how a
/// test keeps a transcript in flight long enough to saturate the intent adapter's backlog.
fn target_app(
    name: &str,
    thing_path: &str,
    request_schema: SchemaName,
    response: Value,
    hold: Option<Arc<Notify>>,
) -> SdkResult<(AdapterApp<RequestLog>, RequestLog)> {
    let log: RequestLog = Arc::new(Mutex::new(Vec::new()));
    let app = AdapterApp::builder(name, thing_path)?
        .egress_none()
        .with_state(Arc::clone(&log))
        .mount_thing(thing_path, Vec::new(), vec![request_schema.clone()])?
        .on_request(
            thing_path,
            request_schema,
            move |req: RequestContext<RequestLog>, payload: Value| {
                let response = response.clone();
                let hold = hold.clone();
                async move {
                    if let Some(hold) = hold {
                        hold.notified().await;
                    }
                    req.state().lock().push(payload);
                    Ok(HandlerResponse::json(response))
                }
            },
        )?
        .build()?;
    Ok((app, log))
}

// ---------------------------------------------------------------------------
// Pipeline fixture
// ---------------------------------------------------------------------------

/// How one test wants the pipeline configured.
struct Options {
    transcript: String,
    speaker: SpeakerClaim,
    critical_policy: CriticalVoicePolicy,
    agent_response: Option<AgentFallbackResponse>,
    fail_tts: bool,
    allow_unverified_queries: bool,
    mount_targets_first: bool,
    verified_speaker_emitters: Vec<PrincipalId>,
    min_wake_interval: Duration,
    kitchen_response: Value,
    /// Overrides the configured intent targets; `None` uses [`intent_targets`].
    targets: Option<Vec<IntentTarget>>,
    /// When `false`, the operator's `ThingId` pin on this adapter's read access to a Critical
    /// target's answer is left out, so the adapter must refuse to submit.
    pin_critical_answer_grants: bool,
    /// When set, the fake kitchen light's handler waits on this before answering, keeping the
    /// transcript that reached it in flight.
    kitchen_hold: Option<Arc<Notify>>,
}

impl Options {
    fn new(transcript: &str) -> Self {
        Self {
            transcript: transcript.to_string(),
            speaker: SpeakerClaim::unverified(),
            critical_policy: CriticalVoicePolicy::Refuse,
            agent_response: None,
            fail_tts: false,
            allow_unverified_queries: false,
            mount_targets_first: false,
            verified_speaker_emitters: Vec::new(),
            min_wake_interval: Duration::from_millis(250),
            kitchen_response: json!({ "on": false, "ok": true }),
            targets: None,
            pin_critical_answer_grants: true,
            kitchen_hold: None,
        }
    }

    fn with_speaker(mut self, speaker: SpeakerClaim) -> Self {
        self.speaker = speaker;
        self
    }

    fn with_critical_policy(mut self, policy: CriticalVoicePolicy) -> Self {
        self.critical_policy = policy;
        self
    }

    fn with_agent_response(mut self, response: AgentFallbackResponse) -> Self {
        self.agent_response = Some(response);
        self
    }

    fn with_failing_tts(mut self) -> Self {
        self.fail_tts = true;
        self
    }

    fn with_unverified_queries(mut self, allowed: bool) -> Self {
        self.allow_unverified_queries = allowed;
        self
    }

    /// Mounts every target adapter **before** the intent adapter is *built*, so the target Things
    /// are older than the intent adapter's grants and no "newly mounted Thing" downgrade can
    /// apply.
    fn with_targets_mounted_first(mut self) -> Self {
        self.mount_targets_first = true;
        self
    }

    fn with_verified_speaker_emitter(mut self, principal: &str) -> Self {
        self.verified_speaker_emitters
            .push(PrincipalId::new(principal).expect("the principal path is valid"));
        self
    }

    /// Overrides the satellite's minimum interval between accepted wakes.
    fn with_min_wake_interval(mut self, interval: Duration) -> Self {
        self.min_wake_interval = interval;
        self
    }

    /// Overrides the fake kitchen light's answer, for example to omit a completion report.
    fn with_kitchen_response(mut self, response: Value) -> Self {
        self.kitchen_response = response;
        self
    }

    /// Replaces the configured intent targets.
    fn with_targets(mut self, targets: Vec<IntentTarget>) -> Self {
        self.targets = Some(targets);
        self
    }

    /// Leaves out the operator's `ThingId` pin on this adapter's read access to a Critical
    /// target's answer.
    fn without_critical_answer_pins(mut self) -> Self {
        self.pin_critical_answer_grants = false;
        self
    }

    /// Makes the fake kitchen light hold every request open until `hold` is notified.
    fn with_kitchen_hold(mut self, hold: Arc<Notify>) -> Self {
        self.kitchen_hold = Some(hold);
        self
    }
}

/// The four fake target adapters plus the fake agent, with their request logs.
struct Targets {
    kitchen_log: RequestLog,
    bedroom_log: RequestLog,
    garage_log: RequestLog,
    lock_log: RequestLog,
    agent_log: RequestLog,
}

/// A fully mounted pipeline plus the handles a test asserts on.
struct Pipeline {
    harness: TestHarness,
    source: Arc<GatedWakeSource>,
    satellite: Arc<AdapterApp<VoiceSatelliteState>>,
    stt: Arc<MockSttBackend>,
    tts: Arc<MockTtsBackend>,
    targets: Targets,
}

/// The targets the intent adapter may actuate or query.
///
/// The garage door is declared `Critical` by the operator even though its request schema is
/// registered `Standard`, and the front door lock is Critical on both axes.
fn intent_targets() -> Vec<IntentTarget> {
    vec![
        IntentTarget::new(
            KITCHEN_LIGHT_PATH,
            TargetKind::Switch,
            vec!["kitchen lights".to_string(), "kitchen light".to_string()],
            switch_request(),
            SafetyClass::Standard,
        )
        .expect("the kitchen light target is valid"),
        IntentTarget::new(
            BEDROOM_LIGHT_PATH,
            TargetKind::Brightness,
            vec!["bedroom".to_string()],
            brightness_request(),
            SafetyClass::Standard,
        )
        .expect("the bedroom light target is valid"),
        IntentTarget::new(
            GARAGE_COVER_PATH,
            TargetKind::Cover,
            vec!["garage".to_string()],
            cover_request(),
            SafetyClass::Critical,
        )
        .expect("the garage door target is valid"),
        IntentTarget::new(
            FRONT_DOOR_LOCK_PATH,
            TargetKind::Lock,
            vec!["front door".to_string()],
            lock_request(),
            SafetyClass::Critical,
        )
        .expect("the front door lock target is valid"),
    ]
}

/// Mounts every fake target adapter plus the fake agent and returns their request logs.
///
/// `intent_principal` is derived with [`adapter_principal`] rather than read back from a built app,
/// so the caller can mount the targets *before* the intent adapter's grants are created.
async fn mount_targets(
    harness: &TestHarness,
    options: &Options,
    intent_principal: &PrincipalId,
) -> Targets {
    let (kitchen_app, kitchen_log) = target_app(
        "fake-kitchen-light",
        KITCHEN_LIGHT_PATH,
        switch_request(),
        options.kitchen_response.clone(),
        options.kitchen_hold.clone(),
    )
    .expect("the fake kitchen light builds");
    harness
        .mount_app(Arc::new(kitchen_app))
        .await
        .expect("the fake kitchen light mounts");

    let (bedroom_app, bedroom_log) = target_app(
        "fake-bedroom-light",
        BEDROOM_LIGHT_PATH,
        brightness_request(),
        json!({ "level": 0.5, "ok": true }),
        None,
    )
    .expect("the fake bedroom light builds");
    harness
        .mount_app(Arc::new(bedroom_app))
        .await
        .expect("the fake bedroom light mounts");

    let (garage_app, garage_log) = target_app(
        "fake-garage-door",
        GARAGE_COVER_PATH,
        cover_request(),
        json!({ "state": "open", "ok": true }),
        None,
    )
    .expect("the fake garage door builds");
    harness
        .mount_app(Arc::new(garage_app))
        .await
        .expect("the fake garage door mounts");
    let garage_thing_id = harness
        .bus()
        .paths()
        .resolve(&Path::new(GARAGE_COVER_PATH).expect("the cover path is valid"))
        .expect("the cover Thing is mounted");

    let (lock_app, lock_log) = target_app(
        "fake-front-door-lock",
        FRONT_DOOR_LOCK_PATH,
        lock_request(),
        json!({ "locked": false, "ok": true }),
        None,
    )
    .expect("the fake front door lock builds");
    let lock_principal = lock_app.manifest().principal.clone();
    harness
        .mount_app(Arc::new(lock_app))
        .await
        .expect("the fake front door lock mounts");
    let lock_thing_id = harness
        .bus()
        .paths()
        .resolve(&Path::new(FRONT_DOOR_LOCK_PATH).expect("the lock path is valid"))
        .expect("the lock Thing is mounted");
    // A `Critical` schema downgrades a path-glob grant to `Ask`, so the lock's own `Receive`
    // and `Emit` authority is pinned to its immutable ThingId. The *requester's* grant is left
    // as a path glob on purpose: the intent adapter declares it `Ask` itself.
    harness
        .pin_adapter_critical_thing(&lock_principal, FRONT_DOOR_LOCK_PATH, lock_request())
        .expect("the lock adapter's Critical grants pin to its ThingId");
    // The intent adapter refuses to submit to a target whose effective class is Critical unless
    // the operator has pinned an `Allow` `Receive` grant for the answer to that target's immutable
    // ThingId: a non-pinned `Allow` on a Critical schema is downgraded by the bus and the answer
    // comes back as a synthetic `Denied` rejection. Both Critical targets get the pin here; a test
    // that wants the refusal turns it off with `Options::without_critical_answer_pins`.
    if options.pin_critical_answer_grants {
        harness
            .pin_thing(
                intent_principal,
                BusAction::Receive,
                lock_thing_id,
                SchemaPattern::Exact(lock_request()),
            )
            .expect("the intent adapter's Receive grant pins to the lock ThingId");
        harness
            .pin_thing(
                intent_principal,
                BusAction::Receive,
                garage_thing_id,
                SchemaPattern::Exact(cover_request()),
            )
            .expect("the intent adapter's Receive grant pins to the cover ThingId");
    }

    let agent_response = options
        .agent_response
        .clone()
        .unwrap_or(AgentFallbackResponse {
            reply_text: Some("unused".to_string()),
            action: None,
            target_path: None,
        });
    let (agent_app, agent_log) = target_app(
        "fake-llm-agent",
        AGENT_PATH,
        agent_fallback_request(),
        serde_json::to_value(&agent_response).expect("the canned agent answer serialises"),
        None,
    )
    .expect("the fake agent builds");
    harness
        .mount_app(Arc::new(agent_app))
        .await
        .expect("the fake agent mounts");

    Targets {
        kitchen_log,
        bedroom_log,
        garage_log,
        lock_log,
        agent_log,
    }
}

/// Mounts the four real voice stages plus every fake target adapter.
///
/// By default the satellite is mounted first (its Thing is where every later stage emits), then
/// the three transform adapters, then the targets — so each target Thing is newly mounted
/// relative to the intent adapter's grants. [`Options::with_targets_mounted_first`] reverses the
/// last two steps **and** builds the intent app afterwards, so the target Things are older than
/// every grant the intent adapter declares; that is the case the bus's own "newly mounted Thing"
/// downgrade cannot cover.
async fn start_pipeline(harness: TestHarness, options: Options) -> Pipeline {
    register_request_schemas(&harness);

    // Stage 1: the satellite.
    let source = Arc::new(GatedWakeSource::new());
    let wake_source: Arc<dyn WakeSource> = Arc::clone(&source) as Arc<dyn WakeSource>;
    let satellite = VoiceSatellite::new(
        VoiceSatelliteConfig::new(SATELLITE_PATH, "kitchen", "hey wrath")
            .expect("the satellite configuration is valid")
            // Replies are emitted on the text-to-speech adapter's own Thing, not on the
            // satellite's, so the satellite observes them there.
            .with_reply_glob(TTS_PATH)
            .expect("the reply glob is valid")
            .with_min_wake_interval(options.min_wake_interval)
            .expect("the minimum wake interval is accepted"),
        wake_source,
    )
    .expect("the satellite builds");
    let clips: Arc<AudioClipStore> = satellite.clips();
    let satellite_app = Arc::new(satellite.build().expect("the satellite manifest is valid"));
    harness
        .mount_app(Arc::clone(&satellite_app))
        .await
        .expect("the satellite mounts");

    // Stage 2: speech-to-text over the shared in-process clip store.
    let stt_backend = Arc::new(MockSttBackend::new().with_default_text(options.transcript.clone()));
    let stt_engine: Arc<dyn SttBackend> = Arc::clone(&stt_backend) as Arc<dyn SttBackend>;
    let stt = SttAdapter::new(
        SttConfig::new(STT_PATH, "/home/**").expect("the STT configuration is valid"),
        stt_engine,
        Arc::clone(&clips),
    )
    .expect("the STT adapter builds");
    harness
        .mount_app(Arc::new(stt.build().expect("the STT manifest is valid")))
        .await
        .expect("the STT adapter mounts");

    // Stage 3: the offline intent adapter, with the guarded agent fallback when asked for.
    let mut intent_config = IntentConfig::new(
        INTENT_PATH,
        "/home/**",
        "/home/**",
        options.targets.clone().unwrap_or_else(intent_targets),
    )
    .expect("the intent configuration is valid")
    .with_critical_policy(options.critical_policy)
    .with_unverified_queries(options.allow_unverified_queries)
    .with_verified_speaker_emitters(options.verified_speaker_emitters.clone());
    if options.agent_response.is_some() {
        intent_config = intent_config.with_agent_fallback(
            AgentFallbackConfig::new(AGENT_PATH, agent_fallback_request())
                .expect("the agent fallback configuration is valid")
                .with_transcript_disclosure(true),
        );
    }
    // Derived, not read back from a built app: grants are stamped when `build()` runs, so a test
    // that needs the operator's pins installed first must know the principal up front.
    let intent_principal = adapter_principal().expect("the intent principal derives");

    let targets = if options.mount_targets_first {
        let targets = mount_targets(&harness, &options, &intent_principal).await;
        let intent = IntentAdapter::new(intent_config).expect("the intent adapter builds");
        let intent_app = intent.build().expect("the intent manifest is valid");
        harness
            .mount_app(Arc::new(intent_app))
            .await
            .expect("the intent adapter mounts");
        targets
    } else {
        let intent = IntentAdapter::new(intent_config).expect("the intent adapter builds");
        let intent_app = intent.build().expect("the intent manifest is valid");
        harness
            .mount_app(Arc::new(intent_app))
            .await
            .expect("the intent adapter mounts");
        mount_targets(&harness, &options, &intent_principal).await
    };

    // Stage 4: text-to-speech, writing its audio into the same clip store.
    let tts_backend = Arc::new(MockTtsBackend::new());
    if options.fail_tts {
        tts_backend.fail_next();
    }
    let tts_engine: Arc<dyn TtsBackend> = Arc::clone(&tts_backend) as Arc<dyn TtsBackend>;
    let tts = TtsAdapter::new(
        TtsConfig::new(TTS_PATH, "/home/**", "/home/**")
            .expect("the TTS configuration is valid"),
        tts_engine,
        Arc::clone(&clips),
    )
    .expect("the TTS adapter builds");
    harness
        .mount_app(Arc::new(tts.build().expect("the TTS manifest is valid")))
        .await
        .expect("the TTS adapter mounts");

    Pipeline {
        harness,
        source,
        satellite: satellite_app,
        stt: stt_backend,
        tts: tts_backend,
        targets,
    }
}

// ---------------------------------------------------------------------------
// Assertion helpers
// ---------------------------------------------------------------------------

/// Polls `condition` until it holds or `budget` runs out, then panics naming `what`.
async fn wait_for(what: &str, budget: Duration, mut condition: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        if condition() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after {budget:?} waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Awaits the next `voice.intent@1` on the intent adapter's own Thing whose route is `route`.
///
/// The intent adapter emits on a Thing it owns (Invariant 1, the owner-fact rule), never on the
/// satellite's. It may emit more than one intent per wake (for example `ask_required` and
/// then `completed`), so this skips the earlier ones instead of asserting on the first.
async fn next_intent_with_route(
    harness: &TestHarness,
    route: IntentRoute,
    budget: Duration,
) -> VoiceIntent {
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "no voice.intent@1 with route {route:?} arrived within {budget:?}"
        );
        let event = harness
            .next_fact_matching(INTENT_PATH, voice_intent(), remaining)
            .await
            .expect("a voice.intent@1 fact arrives on the intent adapter's own path");
        let intent: VoiceIntent = serde_json::from_value(event.payload)
            .expect("the voice.intent@1 payload decodes into a VoiceIntent");
        if intent.route == route {
            return intent;
        }
    }
}

/// Awaits the next `voice.intent@1` on the intent adapter's own Thing whose reason is `reason`.
async fn next_intent_with_reason(
    harness: &TestHarness,
    reason: &str,
    budget: Duration,
) -> VoiceIntent {
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "no voice.intent@1 with reason {reason} arrived within {budget:?}"
        );
        let event = harness
            .next_fact_matching(INTENT_PATH, voice_intent(), remaining)
            .await
            .expect("a voice.intent@1 fact arrives on the intent adapter's own path");
        let intent: VoiceIntent = serde_json::from_value(event.payload)
            .expect("the voice.intent@1 payload decodes into a VoiceIntent");
        if intent.reason.as_deref() == Some(reason) {
            return intent;
        }
    }
}

/// Awaits the `grant.ask@1` the bus emits when it suspends a request for a human approver.
async fn next_ask(harness: &TestHarness) -> GrantAskPayload {
    let event = harness
        .next_fact_matching("/system/bus", SchemaName::grant_ask(), BUS_TIMEOUT)
        .await
        .expect("the bus emits grant.ask@1 for the suspended request");
    serde_json::from_value(event.payload)
        .expect("the grant.ask@1 payload decodes into a GrantAskPayload")
}

/// Approves a suspended `Ask` as a human principal other than the requester.
fn approve_ask(harness: &TestHarness, ask: &GrantAskPayload) {
    let approver = harness
        .register_principal(
            "/principals/approver",
            PrincipalKind::Human,
            SubscriberClass::Standard,
        )
        .expect("the human approver registers");
    harness
        .pin_thing(
            &approver,
            BusAction::Approve,
            ask.thing_id,
            SchemaPattern::Exact(ask.schema.clone()),
        )
        .expect("the approver's Approve grant pins to the target ThingId");
    harness
        .bus()
        .submit_approval(
            &approver,
            GrantApprovalPayload {
                approval_id: ask.approval_id,
                correlation_id: ask.correlation_id,
                payload_hash: ask.payload_hash.clone(),
                expires_at: ask.expires_at,
                approved: true,
                reason: Some("approved by a human in the end-to-end test".to_string()),
            },
        )
        .expect("the bus accepts a human approval bound to the suspended request");
}

/// Awaits the spoken reply the satellite recorded, failing with `what` when none arrives.
async fn wait_for_spoken_reply(pipeline: &Pipeline, what: &str) -> Vec<VoiceReply> {
    wait_for(what, BUS_TIMEOUT, || {
        !pipeline.satellite.state().spoken_replies().is_empty()
    })
    .await;
    pipeline.satellite.state().spoken_replies()
}

/// Subscribes an observer route for `voice.transcript@1` as a principal of `class`.
fn subscribe_transcript_observer(
    harness: &TestHarness,
    principal: &str,
    class: SubscriberClass,
) -> Subscription {
    let id = harness
        .register_principal(principal, PrincipalKind::Adapter, class)
        .expect("the observer principal registers");
    harness
        .allow(&id, BusAction::Receive, "/**", SchemaPattern::Any)
        .expect("the observer's Receive grant installs");
    harness.bus().subscribe(Route::observer(
        id,
        class,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::any()),
            SchemaPattern::Exact(voice_transcript()),
        )
        .with_retained(false),
        DeliveryClass::Latest { capacity: 64 },
    ))
}

/// Emits one `voice.transcript@1` as `emitter`.
///
/// The transcript is injected on an **unowned** Thing inside the intent adapter's subscribe glob:
/// Invariant 1 (the owner-fact rule) forbids a `Fact` on a Thing owned by another principal, so
/// neither the satellite's Thing nor the speech-to-text adapter's is available to an arbitrary
/// emitter. The payload still names the satellite that woke, so the pipeline answers the right
/// room.
fn emit_transcript_as(
    harness: &TestHarness,
    emitter: &PrincipalId,
    text: &str,
    speaker: SpeakerClaim,
) {
    let transcript = VoiceTranscript {
        wake_id: Uuid::now_v7(),
        satellite_path: SATELLITE_PATH.to_string(),
        text: text.to_string(),
        confidence: None,
        language: Some("en".to_string()),
        speaker,
        audio_handle_id: Uuid::now_v7(),
        transcribed_at: Utc::now(),
    };
    // Registering twice in the same test is fine: an already-mounted path is exactly what we want,
    // and `emit_as` below fails loudly if the path is not mounted at all.
    let _ = harness.register_thing(INJECTED_TRANSCRIPT_PATH, vec![voice_transcript()], Vec::new());
    harness
        .emit_as(
            emitter,
            INJECTED_TRANSCRIPT_PATH,
            voice_transcript(),
            serde_json::to_value(&transcript).expect("the transcript serialises"),
        )
        .expect("the transcript is emitted on the injected transcript path");
}

// ---------------------------------------------------------------------------
// 1. The fast local path
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_to_local_light_control_is_fast_and_never_touches_an_llm() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("turn off kitchen lights").with_agent_response(AgentFallbackResponse {
            reply_text: Some("the agent must never be asked on the fast path".to_string()),
            action: None,
            target_path: None,
        }),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent = next_intent_with_route(harness, IntentRoute::LocalFast, BUS_TIMEOUT).await;
    assert_eq!(
        intent.target_path.as_deref(),
        Some(KITCHEN_LIGHT_PATH),
        "the offline matcher must resolve the utterance to the kitchen light"
    );
    assert_eq!(
        intent.action,
        Some(IntentAction::Switch { on: false }),
        "\"turn off kitchen lights\" must become a switch-off action"
    );
    assert!(
        intent.match_micros < 50_000,
        "the offline matcher took {} microseconds, which is not the sub-50ms fast path",
        intent.match_micros
    );

    let requests = pipeline.targets.kitchen_log.lock().clone();
    assert_eq!(
        requests.len(),
        1,
        "the kitchen light must receive exactly one actuation request"
    );
    assert_eq!(
        requests[0].get("action"),
        Some(&json!({ "type": "switch", "on": false })),
        "the actuation payload must carry the switch-off action"
    );
    assert!(
        requests[0].get("speaker").is_none() && requests[0].get("utterance_hash").is_none(),
        "the storable actuation payload must carry only the action and the wake id: {}",
        requests[0]
    );

    wait_for(
        "the TTS backend to synthesize exactly one reply",
        BUS_TIMEOUT,
        || pipeline.tts.calls() == 1,
    )
    .await;

    let replies = wait_for_spoken_reply(&pipeline, "the satellite to record the spoken reply").await;
    assert!(
        replies.iter().any(|reply| reply.text == REPLY_DONE
            && reply.satellite_path == SATELLITE_PATH),
        "the satellite that woke must be the one told to speak \"{REPLY_DONE}\", got {replies:?}"
    );

    assert!(
        pipeline.targets.agent_log.lock().is_empty(),
        "the local fast path must never consult an LLM, but the agent received {:?}",
        pipeline.targets.agent_log.lock()
    );
    assert_eq!(
        pipeline.stt.calls(),
        1,
        "exactly one clip must be transcribed for one wake"
    );
}

// ---------------------------------------------------------------------------
// 2. Invariant 11: a transcript is ephemeral
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_transcript_never_reaches_the_recorder() {
    let harness = TestHarness::new();
    register_request_schemas(&harness);

    let recorder = start_recorder(harness.supervisor(), RecorderConfig::new())
        .expect("the real recorder starts");
    recorder
        .wait_ready()
        .await
        .expect("the recorder's capture route attaches");

    let storage_observer =
        subscribe_transcript_observer(&harness, "/principals/storage-watcher", SubscriberClass::Storage);
    let standard_observer = subscribe_transcript_observer(
        &harness,
        "/principals/standard-watcher",
        SubscriberClass::Standard,
    );

    let pipeline = start_pipeline(harness, Options::new("turn off kitchen lights")).await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    next_intent_with_route(harness, IntentRoute::LocalFast, BUS_TIMEOUT).await;

    // A Standard subscriber does see the transcript, so the event really was on the bus.
    let delivered = tokio::time::timeout(BUS_TIMEOUT, standard_observer.recv())
        .await
        .expect("a Standard observer must receive voice.transcript@1")
        .expect("the Standard observer route stays open");
    assert_eq!(
        delivered.event.schema,
        voice_transcript(),
        "the Standard observer must have been delivered the transcript"
    );

    // A Storage subscriber never does, even holding a `Receive /**` grant.
    assert!(
        tokio::time::timeout(ABSENCE_TIMEOUT, storage_observer.recv())
            .await
            .is_err(),
        "a Storage subscriber must never receive an ephemeral voice.transcript@1"
    );

    // The recorder did capture the pipeline's own non-ephemeral actuation request, so the
    // assertion below cannot pass vacuously.
    let store = recorder.recorder().store();
    let request_query = RecorderQueryRequest {
        schema: Some(switch_request()),
        ..RecorderQueryRequest::default()
    };
    wait_for(
        "the recorder to persist the pipeline's switch.request@1 event",
        BUS_TIMEOUT,
        || {
            store
                .query(&request_query)
                .map(|response| response.total_matched >= 1)
                .unwrap_or(false)
        },
    )
    .await;

    let transcript_query = RecorderQueryRequest {
        schema: Some(voice_transcript()),
        ..RecorderQueryRequest::default()
    };
    let stored = store
        .query(&transcript_query)
        .expect("the recorder store answers a schema query");
    assert_eq!(
        stored.total_matched, 0,
        "the recorder must hold no voice.transcript@1 event"
    );
    assert!(
        stored.events.is_empty(),
        "the recorder must hold no voice.transcript@1 event"
    );
    assert!(
        recorder.recorded_count().expect("the store counts rows") > 0,
        "the recorder must have stored something, otherwise this test proves nothing"
    );
}

// ---------------------------------------------------------------------------
// 3. Invariant 9: an unverified voice cannot unlock a lock
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unverified_voice_cannot_unlock_a_critical_lock() {
    let pipeline = start_pipeline(TestHarness::new(), Options::new("unlock front door")).await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent = next_intent_with_route(harness, IntentRoute::Blocked, BUS_TIMEOUT).await;
    assert_eq!(
        intent.reason.as_deref(),
        Some("critical_target_unverified_speaker"),
        "the refusal must name the unverified speaker as the reason"
    );
    assert_eq!(
        intent.reply_text.as_deref(),
        Some(REPLY_BLOCKED),
        "the refusal must be spoken back to the room"
    );
    assert_eq!(
        intent.target_path.as_deref(),
        Some(FRONT_DOOR_LOCK_PATH),
        "the blocked intent must still name the target it refused"
    );

    assert!(
        pipeline.targets.lock_log.lock().is_empty(),
        "the lock must receive no request at all, got {:?}",
        pipeline.targets.lock_log.lock()
    );
    assert!(
        harness
            .next_event_matching(FRONT_DOOR_LOCK_PATH, lock_request(), ABSENCE_TIMEOUT)
            .await
            .is_err(),
        "no lock.request@1 event may reach the bus for an unverified speaker"
    );

    let replies = wait_for_spoken_reply(&pipeline, "the satellite to be told the request was refused")
        .await;
    assert!(
        replies.iter().any(|reply| reply.text == REPLY_BLOCKED),
        "the satellite must be asked to speak the refusal, got {replies:?}"
    );
}

// ---------------------------------------------------------------------------
// 4. A clean transcript can suspend for a human. A satellite is external.
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn satellite_input_cannot_start_an_approval_or_drive_an_agent_action() {
    for (text, options) in [
        ("unlock front door", Options::new("unlock front door").with_critical_policy(CriticalVoicePolicy::Ask)),
        ("open garage", Options::new("open garage").with_critical_policy(CriticalVoicePolicy::Ask)),
        ("is garage open?", Options::new("is garage open?").with_unverified_queries(true)),
        ("do the clever thing", Options::new("do the clever thing").with_agent_response(AgentFallbackResponse {
            reply_text: None,
            action: Some(IntentAction::Switch { on: true }),
            target_path: Some(KITCHEN_LIGHT_PATH.to_string()),
        })),
    ] {
        let fallback = options.agent_response.is_some();
        let pipeline = start_pipeline(TestHarness::new(), options).await;
        let harness = &pipeline.harness;
        harness.drain_events();
        pipeline.source.push(captured_wake(SpeakerClaim::unverified()));
        if fallback {
            next_intent_with_route(harness, IntentRoute::AgentFallback, BUS_TIMEOUT).await;
        }
        let event = harness.next_fact_matching(INTENT_PATH, voice_intent(), BUS_TIMEOUT).await.unwrap();
        assert!(event.provenance().tainted_by_external);
        let intent: VoiceIntent = serde_json::from_value(event.payload).unwrap();
        assert_eq!(intent.route, IntentRoute::Denied, "{text}");
        assert!(pipeline.targets.lock_log.lock().is_empty());
        assert!(pipeline.targets.garage_log.lock().is_empty());
        assert!(pipeline.targets.kitchen_log.lock().is_empty());
        assert_eq!(harness.bus().pending_ask_count(), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_critical_actuation_from_an_unverified_voice_is_downgraded_to_ask() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("unlock front door").with_critical_policy(CriticalVoicePolicy::Ask),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    emit_transcript_as(harness, &PrincipalId::root(), "unlock front door", SpeakerClaim::unverified());

    let ask_intent = next_intent_with_route(harness, IntentRoute::AskRequired, BUS_TIMEOUT).await;
    assert_eq!(
        ask_intent.reply_text.as_deref(),
        Some(REPLY_ASK),
        "the room must be told that approval is needed"
    );

    let ask = next_ask(harness).await;
    assert_eq!(
        ask.path.as_str(),
        FRONT_DOOR_LOCK_PATH,
        "the suspended request must be the lock"
    );
    assert_eq!(
        ask.schema,
        lock_request(),
        "the suspended request must be the Critical lock request"
    );
    assert!(
        pipeline.targets.lock_log.lock().is_empty(),
        "the lock must not act before a human approves, got {:?}",
        pipeline.targets.lock_log.lock()
    );

    // A human principal other than the requester approves it.
    approve_ask(harness, &ask);

    let completed = next_intent_with_route(harness, IntentRoute::Completed, BUS_TIMEOUT).await;
    assert_eq!(
        completed.target_path.as_deref(),
        Some(FRONT_DOOR_LOCK_PATH),
        "the completed intent must name the lock"
    );

    let requests = pipeline.targets.lock_log.lock().clone();
    assert_eq!(
        requests.len(),
        1,
        "the lock must receive exactly one request once a human approved it"
    );
    assert_eq!(
        requests[0].get("action"),
        Some(&json!({ "type": "lock", "locked": false })),
        "the approved request must be the unlock the speaker asked for"
    );
}

// ---------------------------------------------------------------------------
// 5. A Critical target on a Standard schema still never acts before approval
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_declared_critical_cover_is_never_actuated_before_approval() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("open garage").with_critical_policy(CriticalVoicePolicy::Ask),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    emit_transcript_as(harness, &PrincipalId::root(), "open garage", SpeakerClaim::unverified());

    // `cover.request@1` is registered `Standard`, so the bus's own newly-mounted-Thing downgrade
    // cannot suspend this request: only the adapter's explicit `Ask` grant and its own proof can.
    next_intent_with_route(harness, IntentRoute::AskRequired, BUS_TIMEOUT).await;
    let ask = next_ask(harness).await;
    assert_eq!(ask.path.as_str(), GARAGE_COVER_PATH);
    assert_eq!(ask.schema, cover_request());
    assert!(
        pipeline.targets.garage_log.lock().is_empty(),
        "the cover must receive nothing before a human approves, got {:?}",
        pipeline.targets.garage_log.lock()
    );

    approve_ask(harness, &ask);

    let completed = next_intent_with_route(harness, IntentRoute::Completed, BUS_TIMEOUT).await;
    assert_eq!(completed.target_path.as_deref(), Some(GARAGE_COVER_PATH));
    let requests = pipeline.targets.garage_log.lock().clone();
    assert_eq!(
        requests.len(),
        1,
        "the cover must receive exactly one request once a human approved it"
    );
    assert_eq!(
        requests[0].get("action"),
        Some(&json!({ "type": "cover", "command": "open" })),
        "the approved request must be the open the speaker asked for"
    );
}

// ---------------------------------------------------------------------------
// 6. A lock mounted before the intent adapter still never acts before approval
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lock_mounted_before_the_intent_adapter_is_never_actuated_before_approval() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("unlock front door")
            .with_critical_policy(CriticalVoicePolicy::Ask)
            .with_targets_mounted_first(),
    )
    .await;
    let harness = &pipeline.harness;

    // The premise this test exists for: the target Things were mounted **before** the intent
    // adapter's grants were created, so the bus's incidental "newly mounted Thing on a protected
    // grant" downgrade cannot apply to any of them. Only the adapter's explicit `Ask` grant can
    // suspend the request, and only the operator's `ThingId` pin can let the answer through.
    let lock_path = Path::new(FRONT_DOOR_LOCK_PATH).expect("the lock path is valid");
    let lock_thing_id = harness
        .bus()
        .paths()
        .resolve(&lock_path)
        .expect("the lock Thing is mounted");
    let lock_mounted_at = harness
        .bus()
        .paths()
        .mounted_at(lock_thing_id, &lock_path)
        .expect("the lock Thing records a mount timestamp");
    let intent_principal = adapter_principal().expect("the intent principal derives");
    let answer_grant = harness
        .bus()
        .grants()
        .list_for_principal(&intent_principal)
        .into_iter()
        .find(|grant| {
            grant.action == BusAction::Receive
                && grant.schema == SchemaPattern::Exact(lock_request())
                && matches!(&grant.target, GrantTarget::PathGlob(glob) if glob.as_str() == FRONT_DOOR_LOCK_PATH)
        })
        .expect("the intent adapter declares a path-glob Receive grant for the lock's answer");
    assert!(
        lock_mounted_at < answer_grant.created_at,
        "the lock must be older than the intent adapter's grants, otherwise this test proves \
         nothing: mounted at {lock_mounted_at}, grant created at {}",
        answer_grant.created_at
    );

    harness.drain_events();
    emit_transcript_as(harness, &PrincipalId::root(), "unlock front door", SpeakerClaim::unverified());

    next_intent_with_route(harness, IntentRoute::AskRequired, BUS_TIMEOUT).await;
    let ask = next_ask(harness).await;
    assert_eq!(ask.path.as_str(), FRONT_DOOR_LOCK_PATH);
    assert_eq!(
        ask.reason, "grant requires explicit human approval",
        "the suspension must come from the adapter's own explicit `Ask` grant, not from the \
         bus's newly-mounted-Thing downgrade"
    );
    assert!(
        pipeline.targets.lock_log.lock().is_empty(),
        "a lock older than the intent adapter's grants must still receive nothing before \
         approval, got {:?}",
        pipeline.targets.lock_log.lock()
    );

    approve_ask(harness, &ask);
    next_intent_with_route(harness, IntentRoute::Completed, BUS_TIMEOUT).await;
    assert_eq!(
        pipeline.targets.lock_log.lock().len(),
        1,
        "the lock must act exactly once after a human approved it"
    );
}

// ---------------------------------------------------------------------------
// 6b. An LLM-proposed action: submitted on a Standard target, refused on a Critical one
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_llm_proposed_action_is_submitted_on_a_standard_target_and_refused_on_a_critical_one() {
    // A Standard target: the guard plus provenance are the controls, so a guarded LLM-proposed
    // action really is submitted and answered.
    let standard = start_pipeline(
        TestHarness::new(),
        Options::new("do the clever thing")
            .with_min_wake_interval(Duration::ZERO)
            .with_agent_response(AgentFallbackResponse {
                reply_text: None,
                action: Some(IntentAction::Switch { on: true }),
                target_path: Some(KITCHEN_LIGHT_PATH.to_string()),
            }),
    )
    .await;
    let harness = &standard.harness;
    harness.drain_events();
    emit_transcript_as(harness, &PrincipalId::root(), "do the clever thing", SpeakerClaim::unverified());

    let submitted = next_intent_with_route(harness, IntentRoute::Completed, BUS_TIMEOUT).await;
    assert_eq!(
        submitted.target_path.as_deref(),
        Some(KITCHEN_LIGHT_PATH),
        "an LLM-proposed action on a Standard target must name the target it acted on"
    );
    assert_eq!(
        submitted.action,
        Some(IntentAction::Switch { on: true }),
        "the submitted intent must record the action the agent proposed"
    );
    assert_eq!(
        submitted.reply_text.as_deref(),
        Some(REPLY_DONE),
        "a Standard target that reports completion must be answered, not refused"
    );
    let requests = standard.targets.kitchen_log.lock().clone();
    assert_eq!(
        requests.len(),
        1,
        "the Standard light must receive exactly one LLM-proposed actuation, got {requests:?}"
    );
    assert_eq!(
        requests[0].get("action"),
        Some(&json!({ "type": "switch", "on": true }))
    );

    // A Critical target: refused outright, and no approval prompt is opened on the model's behalf.
    // The speaker claim comes from an allowlisted verifier so the Critical target is listed in the
    // fallback request at all; the guard still treats the LLM-proposed action as unverified.
    let critical = start_pipeline(
        TestHarness::new(),
        Options::new("unused")
            .with_min_wake_interval(Duration::ZERO)
            .with_verified_speaker_emitter(VERIFIER_PATH)
            .with_agent_response(AgentFallbackResponse {
                reply_text: None,
                action: Some(IntentAction::Cover {
                    command: CoverCommand::Open,
                }),
                target_path: Some(GARAGE_COVER_PATH.to_string()),
            }),
    )
    .await;
    let harness = &critical.harness;
    harness.drain_events();
    let verifier = harness
        .register_principal(
            VERIFIER_PATH,
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .expect("the verifier principal registers");
    harness
        .allow(
            &verifier,
            BusAction::Emit,
            "/home/**",
            SchemaPattern::Exact(voice_transcript()),
        )
        .expect("the verifier's Emit grant installs");
    emit_transcript_as(
        harness,
        &verifier,
        "do the clever thing",
        SpeakerClaim::verified(RESIDENT_PRINCIPAL).expect("the principal path is valid"),
    );

    let refused =
        next_intent_with_reason(harness, REASON_AGENT_ACTION_ON_CRITICAL, BUS_TIMEOUT).await;
    assert_eq!(refused.route, IntentRoute::Blocked);
    assert_eq!(
        refused.target_path.as_deref(),
        Some(GARAGE_COVER_PATH),
        "the refusal must name the Critical target it refused"
    );
    assert_eq!(refused.reply_text.as_deref(), Some(REPLY_BLOCKED));
    assert!(
        critical.targets.garage_log.lock().is_empty(),
        "an LLM-proposed action on a Critical target must never reach it, got {:?}",
        critical.targets.garage_log.lock()
    );
    assert!(
        harness
            .next_fact_matching("/system/bus", SchemaName::grant_ask(), ABSENCE_TIMEOUT)
            .await
            .is_err(),
        "an LLM-proposed Critical request must not open an approval prompt"
    );
}

// ---------------------------------------------------------------------------
// 6c. A Critical target needs the operator's pin on this adapter's read access
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_critical_target_without_a_pinned_answer_grant_is_not_submitted() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("unlock front door")
            .with_critical_policy(CriticalVoicePolicy::Ask)
            .without_critical_answer_pins(),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent =
        next_intent_with_reason(harness, REASON_CRITICAL_ANSWER_GRANT_UNPINNED, BUS_TIMEOUT).await;
    assert_eq!(intent.route, IntentRoute::Blocked);
    assert_eq!(
        intent.target_path.as_deref(),
        Some(FRONT_DOOR_LOCK_PATH),
        "the refusal must name the Critical target it refused"
    );
    assert_eq!(
        intent.reply_text.as_deref(),
        Some(REPLY_READ_ACCESS),
        "the room must be told the operator has to approve this adapter's read access, not that \
         the request was denied"
    );
    assert_ne!(
        intent.reply_text.as_deref(),
        Some(wrath_adapter_voice::guard::REPLY_DENIED),
        "an unapproved read grant is not a denial"
    );
    assert!(
        pipeline.targets.lock_log.lock().is_empty(),
        "nothing may reach the lock without the operator's read-access pin, got {:?}",
        pipeline.targets.lock_log.lock()
    );
    assert!(
        harness
            .next_event_matching(FRONT_DOOR_LOCK_PATH, lock_request(), ABSENCE_TIMEOUT)
            .await
            .is_err(),
        "no lock.request@1 event may reach the bus without the pin"
    );
    assert!(
        harness
            .next_fact_matching("/system/bus", SchemaName::grant_ask(), ABSENCE_TIMEOUT)
            .await
            .is_err(),
        "nothing was submitted, so the bus must not suspend anything for approval"
    );
}

// ---------------------------------------------------------------------------
// 6d. The two fail-closed branches that had no test
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registry_critical_schema_on_a_standard_target_cannot_be_submitted() {
    // The lock is configured `Standard` while `lock.request@1` is registered `Critical`, so the
    // effective class is Critical but this adapter's own `Request` grant is `Allow`: the `Ask`
    // proof must fail and nothing may be submitted.
    let targets = vec![IntentTarget::new(
        FRONT_DOOR_LOCK_PATH,
        TargetKind::Lock,
        vec!["front door".to_string()],
        lock_request(),
        SafetyClass::Standard,
    )
    .expect("the lock target is valid")];
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("unlock front door")
            .with_critical_policy(CriticalVoicePolicy::Ask)
            .with_targets(targets),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent = next_intent_with_reason(harness, REASON_CRITICAL_ASK_UNAVAILABLE, BUS_TIMEOUT).await;
    assert_eq!(intent.route, IntentRoute::Blocked);
    assert_eq!(intent.reply_text.as_deref(), Some(REPLY_BLOCKED));
    assert!(
        pipeline.targets.lock_log.lock().is_empty(),
        "the lock log must stay empty when the `Ask` proof fails, got {:?}",
        pipeline.targets.lock_log.lock()
    );
    assert!(
        harness
            .next_event_matching(FRONT_DOOR_LOCK_PATH, lock_request(), ABSENCE_TIMEOUT)
            .await
            .is_err(),
        "no lock.request@1 event may reach the bus when the `Ask` proof fails"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_extra_thing_pinned_allow_request_grant_defeats_the_ask_proof() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("open garage").with_critical_policy(CriticalVoicePolicy::Ask),
    )
    .await;
    let harness = &pipeline.harness;

    // A policy adapter adds a narrower, `ThingId`-pinned `Allow` `Request` grant, which outranks
    // this adapter's own path-glob `Ask`. The adapter cannot tell from the public API which grant
    // the bus would pick, so the proof must fail and nothing may be submitted.
    let garage_thing_id = harness
        .bus()
        .paths()
        .resolve(&Path::new(GARAGE_COVER_PATH).expect("the cover path is valid"))
        .expect("the cover Thing is mounted");
    harness
        .pin_thing(
            &adapter_principal().expect("the intent principal derives"),
            BusAction::Request,
            garage_thing_id,
            SchemaPattern::Exact(cover_request()),
        )
        .expect("the extra pinned Request grant installs");

    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent = next_intent_with_reason(harness, REASON_CRITICAL_ASK_UNAVAILABLE, BUS_TIMEOUT).await;
    assert_eq!(intent.route, IntentRoute::Blocked);
    assert_eq!(intent.target_path.as_deref(), Some(GARAGE_COVER_PATH));
    assert!(
        pipeline.targets.garage_log.lock().is_empty(),
        "the cover log must stay empty when the `Ask` proof fails, got {:?}",
        pipeline.targets.garage_log.lock()
    );
    assert!(
        harness
            .next_event_matching(GARAGE_COVER_PATH, cover_request(), ABSENCE_TIMEOUT)
            .await
            .is_err(),
        "no cover.request@1 event may reach the bus when the `Ask` proof fails"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_backlog_refuses_the_next_transcript_instead_of_dropping_it() {
    let hold = Arc::new(Notify::new());
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("turn off kitchen lights")
            .with_min_wake_interval(Duration::ZERO)
            .with_kitchen_hold(Arc::clone(&hold)),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();

    // Every one of these transcripts parks inside a kitchen-light request that never answers, so
    // the intent adapter's in-flight permits stay taken; the last one has nowhere to go.
    let root = PrincipalId::root();
    for _ in 0..=MAX_INFLIGHT_TRANSCRIPTS {
        emit_transcript_as(
            harness,
            &root,
            "turn off kitchen lights",
            SpeakerClaim::unverified(),
        );
    }

    let intent = next_intent_with_reason(harness, REASON_BACKLOG_FULL, Duration::from_secs(3)).await;
    assert_eq!(
        intent.route,
        IntentRoute::Failed,
        "a refused transcript must be reported as a failure, not silently dropped"
    );
    assert_eq!(
        intent.reply_text.as_deref(),
        Some(wrath_adapter_voice::guard::REPLY_BUSY),
        "the room must be told the adapter is busy"
    );

    // Let the parked requests finish so the fixture tears down promptly.
    hold.notify_waiters();
}

// ---------------------------------------------------------------------------
// 6e. An utterance the grammar cannot read still gets an answer
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thirty_three_word_utterance_is_answered_not_dropped() {
    let long = vec!["please"; 33].join(" ");
    assert_eq!(long.split(' ').count(), 33, "the utterance must exceed the token cap");

    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new(long.as_str()).with_min_wake_interval(Duration::ZERO),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent = next_intent_with_route(harness, IntentRoute::NoMatch, BUS_TIMEOUT).await;
    assert_eq!(
        intent.reply_text.as_deref(),
        Some(REPLY_NO_MATCH),
        "an utterance the grammar cannot tokenise must be answered, never dropped in silence"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thirty_three_word_utterance_still_reaches_the_agent_fallback() {
    let long = vec!["please"; 33].join(" ");
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new(long.as_str())
            .with_min_wake_interval(Duration::ZERO)
            .with_agent_response(AgentFallbackResponse {
                reply_text: Some("I could not tell.".to_string()),
                action: None,
                target_path: None,
            }),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    next_intent_with_route(harness, IntentRoute::Answered, BUS_TIMEOUT).await;

    let agent_requests = pipeline.targets.agent_log.lock().clone();
    assert_eq!(
        agent_requests.len(),
        1,
        "an unreadable utterance must still be offered to the fallback"
    );
    assert_eq!(
        agent_requests[0].get("text").and_then(Value::as_str),
        Some(long.as_str()),
        "the fallback request must carry the utterance, capped at the utterance cap"
    );
}

// ---------------------------------------------------------------------------
// 7. Speaker verification is not a payload field
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_satellite_asserted_verified_claim_cannot_unlock_a_critical_lock() {
    let claimed = SpeakerClaim::verified(RESIDENT_PRINCIPAL).expect("the principal path is valid");
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("unlock front door").with_speaker(claimed),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(
        SpeakerClaim::verified(RESIDENT_PRINCIPAL).expect("the principal path is valid"),
    ));

    let intent = next_intent_with_route(harness, IntentRoute::Blocked, BUS_TIMEOUT).await;
    assert_eq!(
        intent.reason.as_deref(),
        Some("critical_target_unverified_speaker"),
        "a Verified claim from the untrusted satellite must be downgraded before the guard"
    );
    assert!(
        !intent.speaker.is_verified(),
        "the recorded speaker claim must be unverified, got {:?}",
        intent.speaker
    );
    assert!(
        pipeline.targets.lock_log.lock().is_empty(),
        "the lock must receive no request at all, got {:?}",
        pipeline.targets.lock_log.lock()
    );
    assert!(
        harness
            .next_event_matching(FRONT_DOOR_LOCK_PATH, lock_request(), ABSENCE_TIMEOUT)
            .await
            .is_err(),
        "no lock.request@1 event may reach the bus for a satellite-asserted claim"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allowlisted_verifier_emitters_claim_is_honoured() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("unused").with_verified_speaker_emitter(VERIFIER_PATH),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();

    let verifier = harness
        .register_principal(
            VERIFIER_PATH,
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .expect("the verifier principal registers");
    harness
        .allow(
            &verifier,
            BusAction::Emit,
            "/home/**",
            SchemaPattern::Exact(voice_transcript()),
        )
        .expect("the verifier's Emit grant installs");

    emit_transcript_as(
        harness,
        &verifier,
        "unlock front door",
        SpeakerClaim::verified(RESIDENT_PRINCIPAL).expect("the principal path is valid"),
    );

    // The claim is honoured: the guard allows the verified speaker, so the request is submitted
    // (and suspends for a human because the target is Critical) instead of being blocked.
    let ask_intent = next_intent_with_route(harness, IntentRoute::AskRequired, BUS_TIMEOUT).await;
    assert_eq!(
        ask_intent.target_path.as_deref(),
        Some(FRONT_DOOR_LOCK_PATH)
    );
    assert!(
        ask_intent.speaker.is_verified(),
        "an allowlisted emitter's Verified claim must reach the guard: {:?}",
        ask_intent.speaker
    );

    let ask = next_ask(harness).await;
    approve_ask(harness, &ask);
    next_intent_with_route(harness, IntentRoute::Completed, BUS_TIMEOUT).await;

    let requests = pipeline.targets.lock_log.lock().clone();
    assert_eq!(requests.len(), 1, "the lock must act once after approval");
    assert_eq!(
        requests[0].get("action"),
        Some(&json!({ "type": "lock", "locked": false }))
    );
}

// ---------------------------------------------------------------------------
// 8. A prompt-injected transcript can never unlock a lock
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_llm_fallback_can_never_unlock_a_critical_lock() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("do the clever thing").with_agent_response(AgentFallbackResponse {
            reply_text: None,
            action: Some(IntentAction::Lock { locked: false }),
            target_path: Some(FRONT_DOOR_LOCK_PATH.to_string()),
        }),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent = next_intent_with_route(harness, IntentRoute::Blocked, BUS_TIMEOUT).await;
    assert_eq!(
        intent.reason.as_deref(),
        Some("agent_target_not_allowed"),
        "a Critical target withheld from an unverified speaker must not be reachable through \
         the fallback answer"
    );
    assert_eq!(
        intent.reply_text.as_deref(),
        Some(REPLY_BLOCKED),
        "the refusal must be spoken back to the room"
    );
    assert_eq!(
        intent.action,
        Some(IntentAction::Lock { locked: false }),
        "the blocked intent must record the action the agent proposed"
    );
    assert_eq!(
        intent.target_path, None,
        "an unknown target must be reported without a target path so the refusal is observable"
    );

    assert!(
        pipeline.targets.lock_log.lock().is_empty(),
        "an LLM-proposed unlock must never reach the lock, got {:?}",
        pipeline.targets.lock_log.lock()
    );
    assert!(
        harness
            .next_event_matching(FRONT_DOOR_LOCK_PATH, lock_request(), ABSENCE_TIMEOUT)
            .await
            .is_err(),
        "no lock.request@1 event may reach the bus for an LLM-proposed action"
    );

    let agent_requests = pipeline.targets.agent_log.lock().clone();
    assert_eq!(
        agent_requests.len(),
        1,
        "the agent fallback must have been consulted exactly once"
    );
    assert_eq!(
        agent_requests[0].get("text").and_then(Value::as_str),
        Some("do the clever thing"),
        "the fallback request must carry the transcript the guard then re-checked"
    );
    assert!(
        agent_requests[0]
            .get("allowed_targets")
            .and_then(Value::as_array)
            .map(|targets| targets
                .iter()
                .all(|target| target.get("path").and_then(Value::as_str)
                    != Some(FRONT_DOOR_LOCK_PATH)))
            .unwrap_or(false),
        "a Critical target must not be listed for an unverified speaker: {}",
        agent_requests[0]
    );
}

// ---------------------------------------------------------------------------
// 9. The agent fallback obeys the target kind and the target list
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_llm_proposed_action_is_blocked_when_the_target_kind_forbids_it() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("do the clever thing")
            .with_min_wake_interval(Duration::ZERO)
            .with_agent_response(AgentFallbackResponse {
                reply_text: None,
                action: Some(IntentAction::Lock { locked: false }),
                target_path: Some(KITCHEN_LIGHT_PATH.to_string()),
            }),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent = next_intent_with_reason(harness, "agent_action_kind_not_allowed", BUS_TIMEOUT).await;
    assert_eq!(
        intent.target_path.as_deref(),
        Some(KITCHEN_LIGHT_PATH),
        "a known target keeps its path in the refusal"
    );
    assert_eq!(intent.reply_text.as_deref(), Some(REPLY_BLOCKED));
    assert!(
        pipeline.targets.kitchen_log.lock().is_empty(),
        "a lock action must never reach a switch target, got {:?}",
        pipeline.targets.kitchen_log.lock()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_llm_proposed_target_path_that_is_not_valid_is_refused_without_a_path() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("do the clever thing")
            .with_min_wake_interval(Duration::ZERO)
            .with_agent_response(AgentFallbackResponse {
                reply_text: None,
                action: Some(IntentAction::Switch { on: true }),
                target_path: Some("not a totm path".to_string()),
            }),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent = next_intent_with_reason(harness, "agent_target_path_invalid", BUS_TIMEOUT).await;
    assert_eq!(
        intent.target_path, None,
        "an invalid path must be reported with target_path: None so the refusal is observable"
    );
    assert_eq!(intent.route, IntentRoute::Blocked);
    assert!(
        pipeline.targets.kitchen_log.lock().is_empty(),
        "nothing may be requested for an invalid path"
    );
}

// ---------------------------------------------------------------------------
// 10. The fallback is an explicit disclosure decision
// ---------------------------------------------------------------------------

#[test]
fn the_agent_fallback_is_refused_without_an_explicit_disclosure_decision() {
    let fallback = AgentFallbackConfig::new(AGENT_PATH, agent_fallback_request())
        .expect("the fallback path and deadline are valid");
    assert!(
        !fallback.allow_transcript_disclosure,
        "transcript disclosure must default to false"
    );

    let config = IntentConfig::new("/home/voice/intent", "/home/**", "/home/**", intent_targets())
        .expect("the intent configuration is valid")
        .with_agent_fallback(fallback.clone());
    let err = IntentAdapter::new(config).expect_err("an undisclosed fallback must be refused");
    let message = err.to_string();
    assert!(
        message.contains("storable"),
        "the refusal must say that enabling it makes utterances storable: {message}"
    );

    let accepted = IntentConfig::new("/home/voice/intent", "/home/**", "/home/**", intent_targets())
        .expect("the intent configuration is valid")
        .with_agent_fallback(fallback.with_transcript_disclosure(true));
    assert!(IntentAdapter::new(accepted).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enabling_the_fallback_keeps_the_utterance_out_of_a_scoped_recorder() {
    let harness = TestHarness::new();
    register_request_schemas(&harness);

    // A recorder whose capture grant covers the home but **not** the agent path: that scope is
    // the only mitigation available, because core has no `private` label.
    let recorder = start_recorder(
        harness.supervisor(),
        RecorderConfig::new().with_capture_filter(
            GrantTarget::PathGlob(PathGlob::new("/home/**").expect("the glob is valid")),
            SchemaPattern::Any,
        ),
    )
    .expect("the real recorder starts");
    recorder
        .wait_ready()
        .await
        .expect("the recorder's capture route attaches");

    let pipeline = start_pipeline(
        harness,
        Options::new("what is the weather like")
            .with_min_wake_interval(Duration::ZERO)
            .with_agent_response(AgentFallbackResponse {
                reply_text: Some("I could not tell.".to_string()),
                action: None,
                target_path: None,
            }),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();

    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));
    next_intent_with_route(harness, IntentRoute::Answered, BUS_TIMEOUT).await;

    let agent_requests = pipeline.targets.agent_log.lock().clone();
    assert_eq!(
        agent_requests.len(),
        1,
        "the fallback must have run once with the unmatched utterance"
    );
    assert_eq!(
        agent_requests[0].get("text").and_then(Value::as_str),
        Some("what is the weather like"),
        "the fallback request must carry the utterance"
    );

    // A probe event under `/home/**`, so the assertion below cannot pass vacuously: the capture
    // route really is live and really does store non-ephemeral events in the home. It goes on an
    // unowned Thing because Invariant 1 (the owner-fact rule) forbids a `Fact` on a Thing owned by
    // another principal, and every fake target owns its own Thing.
    harness
        .register_thing(
            RECORDER_PROBE_PATH,
            vec![switch_request()],
            Vec::new(),
        )
        .expect("the probe Thing registers");
    harness
        .emit(
            RECORDER_PROBE_PATH,
            switch_request(),
            json!({ "probe": true }),
        )
        .expect("the probe event is emitted on a home path");

    let store = recorder.recorder().store();
    wait_for(
        "the recorder to persist the probe event",
        BUS_TIMEOUT,
        || {
            store
                .query(&RecorderQueryRequest {
                    schema: Some(switch_request()),
                    ..RecorderQueryRequest::default()
                })
                .map(|response| response.total_matched >= 1)
                .unwrap_or(false)
        },
    )
    .await;

    let everything = store
        .query(&RecorderQueryRequest::default())
        .expect("the recorder store answers an unfiltered query");
    assert!(
        !everything.events.is_empty(),
        "the recorder must hold something, otherwise this test proves nothing"
    );
    for event in &everything.events {
        let encoded = serde_json::to_string(&event.payload).expect("the payload serialises");
        assert!(
            !encoded.contains("what is the weather like"),
            "the utterance text must not appear in any stored event: {} on {}",
            event.schema,
            event.path
        );
    }

    // The transcript left the ephemeral pipeline only on the fallback request, which this
    // recorder's capture grant does not cover.
    let fallback_stored = store
        .query(&RecorderQueryRequest {
            schema: Some(agent_fallback_request()),
            ..RecorderQueryRequest::default()
        })
        .expect("the recorder store answers a schema query");
    assert_eq!(
        fallback_stored.total_matched, 0,
        "the fallback request is outside this recorder's capture grant, so it must not be stored"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enabling_the_fallback_lets_a_default_scoped_recorder_store_the_utterance() {
    // The companion to the mitigation test above, pinning the documented gap: `wrath-core`
    // implements no `private` label, so a Recorder with the **default** capture scope stores the
    // verbatim utterance once transcript disclosure is enabled. If a future core `private` label
    // closes the gap, this assertion flips and must be updated deliberately.
    let harness = TestHarness::new();
    register_request_schemas(&harness);

    let recorder = start_recorder(harness.supervisor(), RecorderConfig::new())
        .expect("the real recorder starts");
    recorder
        .wait_ready()
        .await
        .expect("the recorder's capture route attaches");

    let pipeline = start_pipeline(
        harness,
        Options::new("what is the weather like")
            .with_min_wake_interval(Duration::ZERO)
            .with_agent_response(AgentFallbackResponse {
                reply_text: Some("I could not tell.".to_string()),
                action: None,
                target_path: None,
            }),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();

    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));
    next_intent_with_route(harness, IntentRoute::Answered, BUS_TIMEOUT).await;

    let store = recorder.recorder().store();
    let fallback_query = RecorderQueryRequest {
        schema: Some(agent_fallback_request()),
        ..RecorderQueryRequest::default()
    };
    wait_for(
        "the default-scoped recorder to persist the fallback request",
        BUS_TIMEOUT,
        || {
            store
                .query(&fallback_query)
                .map(|response| response.total_matched >= 1)
                .unwrap_or(false)
        },
    )
    .await;

    let stored = store
        .query(&fallback_query)
        .expect("the recorder store answers a schema query");
    assert!(
        stored.events.iter().any(|event| {
            serde_json::to_string(&event.payload)
                .expect("the payload serialises")
                .contains("what is the weather like")
        }),
        "a Recorder with the default capture scope stores the verbatim utterance once transcript \
         disclosure is enabled: this is the documented `private`-label gap, got {:?}",
        stored.events
    );
}

// ---------------------------------------------------------------------------
// 11. Reading state is not actuating, and the default is to refuse it
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unverified_query_of_a_critical_target_is_blocked_by_default() {
    let pipeline = start_pipeline(TestHarness::new(), Options::new("is garage open?")).await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent = next_intent_with_route(harness, IntentRoute::Blocked, BUS_TIMEOUT).await;
    assert_eq!(
        intent.reason.as_deref(),
        Some("critical_query_unverified_speaker"),
        "an unverified voice must not read a Critical target by default"
    );
    assert_eq!(intent.reply_text.as_deref(), Some(REPLY_BLOCKED));
    assert!(
        pipeline.targets.garage_log.lock().is_empty(),
        "no request may be sent for a refused query, got {:?}",
        pipeline.targets.garage_log.lock()
    );
    assert!(
        harness
            .next_event_matching(GARAGE_COVER_PATH, cover_request(), ABSENCE_TIMEOUT)
            .await
            .is_err(),
        "no cover.request@1 event may reach the bus for a refused query"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_critical_query_is_answered_when_the_operator_allows_unverified_queries() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("is garage open?").with_unverified_queries(true),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    emit_transcript_as(harness, &PrincipalId::root(), "is garage open?", SpeakerClaim::unverified());

    // The garage door is a Critical target, so the query suspends for a human like any other
    // request to it; once approved the answer is spoken.
    next_intent_with_route(harness, IntentRoute::AskRequired, BUS_TIMEOUT).await;
    let ask = next_ask(harness).await;
    assert_eq!(ask.path.as_str(), GARAGE_COVER_PATH);
    approve_ask(harness, &ask);

    let answered = next_intent_with_route(harness, IntentRoute::Completed, BUS_TIMEOUT).await;
    assert_eq!(
        answered.action,
        Some(IntentAction::Query {
            question: "open".to_string()
        }),
        "\"is garage open?\" must become a state query, not an actuation"
    );
    assert_eq!(
        answered.reply_text.as_deref(),
        Some("The garage is open."),
        "the spoken answer must be derived from the cover's own response payload"
    );

    let requests = pipeline.targets.garage_log.lock().clone();
    assert_eq!(
        requests.len(),
        1,
        "the query must be submitted exactly once once a human approved it"
    );

    wait_for(
        "the satellite to speak the answer",
        BUS_TIMEOUT,
        || {
            pipeline
                .satellite
                .state()
                .spoken_replies()
                .iter()
                .any(|reply| reply.text.contains("open"))
        },
    )
    .await;
    let replies = pipeline.satellite.state().spoken_replies();
    assert!(
        replies
            .iter()
            .any(|reply| reply.text.contains("open") && reply.satellite_path == SATELLITE_PATH),
        "the spoken reply must mention the cover's state, got {replies:?}"
    );
}

// ---------------------------------------------------------------------------
// 12. Truthful silence and truthful outcomes
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_tts_backend_emits_no_reply() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("turn off kitchen lights").with_failing_tts(),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    next_intent_with_route(harness, IntentRoute::LocalFast, BUS_TIMEOUT).await;
    assert_eq!(
        pipeline.targets.kitchen_log.lock().len(),
        1,
        "the light must still receive its request: a failed synthesis is not a failed actuation"
    );

    wait_for(
        "the TTS backend to attempt exactly one synthesis",
        BUS_TIMEOUT,
        || pipeline.tts.calls() == 1,
    )
    .await;

    assert!(
        harness
            .next_fact_matching(TTS_PATH, voice_reply(), ABSENCE_TIMEOUT)
            .await
            .is_err(),
        "a failed synthesis must emit no voice.reply@1 rather than a false confirmation"
    );
    assert!(
        pipeline.satellite.state().spoken_replies().is_empty(),
        "the satellite must not be asked to speak an answer that was never produced"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_does_not_report_completion_is_not_confirmed() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("turn off kitchen lights")
            .with_kitchen_response(json!({ "on": false })),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent = next_intent_with_route(harness, IntentRoute::Unknown, BUS_TIMEOUT).await;
    assert_eq!(
        intent.reply_text.as_deref(),
        Some(REPLY_UNKNOWN),
        "an answer that does not report completion must not be spoken as \"Done.\""
    );
    assert_eq!(
        pipeline.targets.kitchen_log.lock().len(),
        1,
        "the request was still delivered; only its outcome is unknown"
    );

    let replies = wait_for_spoken_reply(&pipeline, "the satellite to be told the outcome is unknown").await;
    assert!(
        replies.iter().any(|reply| reply.text == REPLY_UNKNOWN),
        "the satellite must be asked to say it could not confirm, got {replies:?}"
    );
    assert!(
        !replies.iter().any(|reply| reply.text == REPLY_DONE),
        "no reply may claim the action completed, got {replies:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_matches_and_no_fallback_says_so() {
    let pipeline = start_pipeline(TestHarness::new(), Options::new("what is the weather like")).await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent = next_intent_with_route(harness, IntentRoute::NoMatch, BUS_TIMEOUT).await;
    assert_eq!(intent.reply_text.as_deref(), Some(REPLY_NO_MATCH));
    assert!(
        pipeline.targets.agent_log.lock().is_empty(),
        "no fallback is configured, so no agent may be consulted"
    );
}

// ---------------------------------------------------------------------------
// 13. The satellite rate-limits wakes
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_wakes_drives_only_one_transcript() {
    let pipeline = start_pipeline(
        TestHarness::new(),
        Options::new("turn off kitchen lights").with_min_wake_interval(Duration::from_secs(30)),
    )
    .await;
    let harness = &pipeline.harness;
    harness.drain_events();
    for _ in 0..3 {
        pipeline.source.push(captured_wake(SpeakerClaim::unverified()));
    }

    next_intent_with_route(harness, IntentRoute::LocalFast, BUS_TIMEOUT).await;

    // Once the satellite asks for a fourth wake it has emitted or dropped all three, so the
    // number of `voice.wake@1` on the bus is final. The bus hands an emitted event to every
    // subscriber's queue inside `emit`, so the harness already holds each one: a zero budget
    // only drains what is queued and never waits for more.
    pipeline.source.wait_until_drained().await;
    harness
        .next_fact_matching(SATELLITE_PATH, voice_wake(), BUS_TIMEOUT)
        .await
        .expect("the accepted wake reached the bus");
    assert!(
        harness
            .next_fact_matching(SATELLITE_PATH, voice_wake(), Duration::ZERO)
            .await
            .is_err(),
        "a burst of wakes inside the minimum interval must put exactly one wake on the bus"
    );

    // With one wake on the bus and its intent already answered, nothing is left in flight.
    assert_eq!(
        pipeline.stt.calls(),
        1,
        "a burst of wakes inside the minimum interval must drive exactly one transcription"
    );
    assert_eq!(
        pipeline.targets.kitchen_log.lock().len(),
        1,
        "the light must receive exactly one actuation for one accepted wake"
    );
}

// ---------------------------------------------------------------------------
// 14. The offline grammar covers dimming too
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_brightness_command_resolves_offline() {
    let pipeline = start_pipeline(TestHarness::new(), Options::new("set bedroom to 50%")).await;
    let harness = &pipeline.harness;
    harness.drain_events();
    pipeline.source.push(captured_wake(SpeakerClaim::unverified()));

    let intent = next_intent_with_route(harness, IntentRoute::LocalFast, BUS_TIMEOUT).await;
    assert_eq!(
        intent.action,
        Some(IntentAction::Brightness { level: 0.5 }),
        "\"set bedroom to 50%\" must become a normalised brightness level"
    );
    assert_eq!(
        intent.target_path.as_deref(),
        Some(BEDROOM_LIGHT_PATH),
        "the offline matcher must resolve the utterance to the bedroom light"
    );

    let requests = pipeline.targets.bedroom_log.lock().clone();
    assert_eq!(
        requests.len(),
        1,
        "the bedroom light must receive exactly one brightness request"
    );
    assert_eq!(
        requests[0].get("action"),
        Some(&json!({ "type": "brightness", "level": 0.5 })),
        "the request payload must carry level 0.5"
    );
    assert!(
        pipeline.targets.kitchen_log.lock().is_empty(),
        "a bedroom command must never reach the kitchen light"
    );
    assert!(
        pipeline.targets.agent_log.lock().is_empty(),
        "a brightness command must be resolved offline, never by an LLM"
    );
}

// ---------------------------------------------------------------------------
// 15. The satellite owns its own path only
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_satellite_owns_only_its_own_path() {
    let pipeline = start_pipeline(TestHarness::new(), Options::new("turn off kitchen lights")).await;
    let manifest = pipeline.satellite.manifest();
    assert_eq!(
        manifest.owned_prefix.as_str(),
        SATELLITE_PATH,
        "a satellite must own its own path, never the room above it"
    );
    assert!(
        !manifest.schemas_emitted.contains(&voice_reply()),
        "the satellite never emits voice.reply@1, so it must not declare it"
    );

    // A neighbouring path in the same room is outside the satellite's grants.
    let neighbour = Path::new(KITCHEN_LIGHT_PATH).expect("the path is valid");
    assert!(
        !neighbour.is_under(&manifest.owned_prefix),
        "the kitchen light must not be inside the satellite's owned prefix"
    );

    // The reply grant is scoped to where replies are actually emitted: the text-to-speech
    // adapter's own Thing, because Invariant 1 forbids a Fact on a Thing owned by another
    // principal. A reply for another satellite is ignored even when it is observed.
    let reply_grants: Vec<_> = manifest
        .bus_grants
        .iter()
        .filter(|grant| {
            grant.action == BusAction::Receive
                && grant.schema == SchemaPattern::Exact(voice_reply())
        })
        .collect();
    assert_eq!(
        reply_grants.len(),
        1,
        "the satellite must declare exactly one voice.reply@1 Receive grant"
    );
    for grant in reply_grants {
        assert!(
            matches!(&grant.target, GrantTarget::PathGlob(glob) if glob.as_str() == TTS_PATH),
            "the voice.reply@1 grant must be scoped to the configured reply glob, got {:?}",
            grant.target
        );
    }

    // An `ExternalUntrusted` adapter needs no `RegisterSchema` grant for a schema it only parses:
    // the text-to-speech adapter, the only stage that emits a reply, registers `voice.reply@1`.
    assert!(
        !manifest.bus_grants.iter().any(|grant| {
            grant.action == BusAction::RegisterSchema
                && grant.schema == SchemaPattern::Exact(voice_reply())
        }),
        "the satellite must not register voice.reply@1: it never emits one"
    );
    assert!(
        !manifest
            .bus_grants
            .iter()
            .any(|grant| grant.action == BusAction::Emit && grant.schema == SchemaPattern::Exact(voice_reply())),
        "the satellite must never hold an Emit grant for voice.reply@1"
    );
}
