//! Stage 1 of the voice pipeline: the wake-word satellite.
//!
//! A satellite is a Thing mounted at a path such as `/home/rooms/kitchen/voice_satellite`. It
//! detects a wake word locally, keeps the captured audio **inside the adapter process** and
//! emits a single `voice.wake@1` Fact that carries nothing but an ephemeral
//! [`AudioStreamHandle`].
//!
//! # Why audio bytes never travel on the bus
//!
//! Invariant 10 of `research/PRIMITIVES.md` says an event carries a handle id, never a usable
//! token or URL, so a stored event is not a key. Camera frames obey the same rule: the bus
//! routes a handle, and the bytes are redeemed out of band by a granted principal. Audio is at
//! least as sensitive as video — it is a recording of a room and of the people in it — so this
//! adapter applies the identical posture. A `voice.wake@1` payload is small, structured and
//! free of audio; the bytes live in a bounded in-process [`AudioClipStore`] and are handed out
//! once, in process, through [`AudioClipStore::take`]. Nothing here writes to disk: the core
//! stores nothing (principle 8) and a satellite must not become a recorder by accident.
//!
//! # Why the satellite is `ExternalUntrusted`
//!
//! Invariant 9 says `human` means an authenticated person, and an unrecognised voice is not
//! one. A wake word proves only that *something* made a sound in a room; it is a microphone in
//! a shared space, reachable by a guest, a delivery driver or a television. The adapter
//! therefore declares [`PrincipalKind::ExternalUntrusted`], so the bus stamps
//! `external_untrusted` provenance on everything it emits and the taint follows `caused_by`
//! into every downstream stage. The satellite never claims a speaker identity: whatever
//! [`SpeakerClaim`] its source reported is **downgraded to unverified** before it is emitted,
//! because a satellite cannot verify anybody — it is the untrusted party. Verification has to
//! come from a separate, deliberately trusted verifier adapter, and
//! [`crate::intent::IntentConfig::verified_speaker_emitters`] is where such a principal is
//! named. The safety decision is made later by [`crate::guard`].
//!
//! # What the satellite owns
//!
//! The manifest's `owned_prefix` is the satellite Thing's **own** path, not its parent
//! directory. `totem_adapter_sdk::totem_core::Path::is_under` is inclusive and the SDK's owned glob
//! `{prefix}/**` matches the prefix itself, so a satellite at `/home/voice_satellite` owns
//! exactly that path and any descendant of it: it may emit on its own path and descendants and
//! nowhere else, and it may not call `replace_hardware` on a neighbouring thing. Its
//! `voice.reply@1` `Receive` grant is scoped to [`VoiceSatelliteConfig::reply_glob`], because
//! Invariant 1 (the owner-fact rule) makes [`crate::tts`] emit its reply on a Thing of its own
//! rather than on this satellite's; a reply is only recorded when its
//! [`VoiceReply::satellite_path`] names this satellite. `voice.reply@1` is **not** in the
//! manifest's emitted schemas nor in the Thing's advertised emitted list, because
//! this adapter never emits one. The satellite also does not register `voice.reply@1`: an
//! `ExternalUntrusted` adapter needs no `RegisterSchema` grant for a schema it only parses, and
//! [`crate::tts`] — the only stage that emits one — registers it.
//!
//! # Why the clip store is bounded and single use
//!
//! An unbounded audio buffer is a memory-exhaustion bug and a privacy bug at the same time.
//! [`AudioClipStore`] therefore caps both the number of clips ([`MAX_CLIPS`]) and the size of
//! one clip ([`MAX_CLIP_BYTES`]), evicts the oldest clip when it is full, prunes anything past
//! its expiry before every read, and hands a clip out at most once: [`AudioClipStore::take`]
//! removes it, so a handle cannot be replayed and a leaked handle id is worthless after the
//! first redemption or after [`MAX_CLIP_TTL`], whichever comes first. The satellite also
//! redeems a synthesised reply clip when it records the reply, so the shared store does not
//! fill with speech nobody ever played.
//!
//! # Rate limiting
//!
//! Nothing upstream of a satellite is trusted to be quiet. The wake loop enforces a
//! configurable minimum interval between wakes ([`VoiceSatelliteConfig::min_wake_interval`],
//! 250 ms by default) and drops a faster wake with a warning, and the manifest's
//! `voice.wake@1` `Emit` grant carries a matching `max_rate` cooldown so the bus enforces the
//! same bound independently of this adapter's own loop. The two clocks are not the same clock:
//! the adapter measures the interval at **capture** and the bus measures its cooldown at
//! **emit**, so ordinary jitter could make the bus reject a wake this adapter already accepted
//! and leave an orphaned clip behind. The adapter-side interval is therefore deliberately
//! strictly longer than the declared cooldown, by [`WAKE_COOLDOWN_MARGIN`], and a wake whose
//! emit fails anyway has its clip taken back out of the store.
//!
//! # Removability
//!
//! Per `RULES.md` rule 2 this adapter is removable: it is an ordinary adapter built from the
//! public SDK, it owns no core state, and deleting it leaves the bus, the other adapters and
//! the other three voice stages untouched. A flow that routes `voice.wake@1` simply stops
//! receiving wakes; nothing in the core depends on a satellite existing.
//!
//! # Invariants upheld here
//!
//! - Invariant 9: the manifest declares [`PrincipalKind::ExternalUntrusted`], and no payload
//!   claim from this adapter is ever `Verified`.
//! - Invariant 10: only a handle id reaches the bus; bytes stay in process and expire.
//! - Invariant 11: `voice.wake@1` and `voice.reply@1` are registered `ephemeral` by
//!   [`crate::schemas`], so a Recorder or an Agent subscriber never receives them.
//! - Invariant 3: wakes are rate limited, both in this adapter and by a grant constraint.
//! - Invariant 7: the manifest declares no network egress and no secret handle at all.
//! - No panics, no unbounded collections, no blocking I/O, no `unsafe`.
//!
//! # Clean room
//!
//! Nothing here is copied from another project. The wake-word stage is modelled only on
//! Totem's own primitives; the handle-out-of-band pattern follows Invariant 10 of
//! `research/PRIMITIVES.md`.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use tokio::sync::watch;
use totem_adapter_sdk::{AdapterApp, AdapterRuntime, SdkError, SdkResult, ThingHandle};
use totem_adapter_sdk::totem_core::{
    BusAction, DeliveryClass, Event, Grant, GrantConstraints, GrantEffect, GrantTarget, Path,
    PathGlob, PrincipalId, PrincipalKind, RateLimit, SchemaPattern,
};
use uuid::Uuid;

use crate::error::{VoiceError, VoiceResult};
use crate::schemas::{
    is_valid_label, is_valid_room, voice_reply, voice_wake, voice_wake_schema, AudioStreamHandle,
    SpeakerClaim, SpeakerTrust, VoiceReply, VoiceWake, MAX_AUDIO_KIND_LEN, MAX_CHANNELS,
    MAX_SAMPLE_RATE_HZ, MAX_WAKE_WORD_LEN, MIN_SAMPLE_RATE_HZ,
};

/// Maximum number of clips a single [`AudioClipStore`] may hold at once.
///
/// Bounds the memory a satellite can pin: at most [`MAX_CLIPS`] clips of at most
/// [`MAX_CLIP_BYTES`] each.
pub const MAX_CLIPS: usize = 32;

/// Maximum size in bytes of one captured clip, regardless of the store's own limit.
pub const MAX_CLIP_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of spoken replies a satellite keeps in its bounded log.
pub const MAX_SPOKEN_REPLIES: usize = 32;

/// Shortest clip time-to-live a caller may ask for.
///
/// A clip that lives less than this is not usable by the next pipeline stage, so a shorter
/// request is clamped up rather than honoured.
pub const MIN_CLIP_TTL: Duration = Duration::from_secs(5);

/// Longest clip time-to-live a caller may ask for.
///
/// Keeps a captured recording from lingering in memory: a handle is a short-lived capability,
/// never a durable archive.
pub const MAX_CLIP_TTL: Duration = Duration::from_secs(300);

/// Default clip time-to-live used by [`VoiceSatelliteConfig::new`].
const DEFAULT_CLIP_TTL: Duration = Duration::from_secs(30);

/// Default clip count used by [`VoiceSatelliteConfig::new`].
const DEFAULT_MAX_CLIPS: usize = 8;

/// Default per-clip byte limit used by [`VoiceSatelliteConfig::new`] (4 MiB).
const DEFAULT_MAX_CLIP_BYTES: usize = 4 * 1024 * 1024;

/// Default minimum interval between two accepted wakes (250 ms).
pub const DEFAULT_MIN_WAKE_INTERVAL: Duration = Duration::from_millis(250);

/// Largest minimum wake interval an operator may configure (60 s).
pub const MAX_MIN_WAKE_INTERVAL: Duration = Duration::from_secs(60);

/// Burst size of the `max_rate` constraint declared on the satellite's `voice.wake@1` `Emit`
/// grant. The cooldown carries the real bound; this only stops a single unbounded burst from
/// being accepted inside one window.
const WAKE_RATE_BURST: u32 = 64;

/// Window of the `max_rate` constraint declared on the satellite's `voice.wake@1` `Emit` grant.
const WAKE_RATE_WINDOW_MS: u64 = 1_000;

/// Pause before retrying after a rejected wake or a failing wake source.
///
/// A source that fails instantly must not spin this loop hot; the pause is always raced
/// against shutdown so it can never delay a stop.
const ERROR_BACKOFF_MS: u64 = 50;

/// Extra time the adapter-side wake interval adds on top of
/// [`VoiceSatelliteConfig::min_wake_interval`].
///
/// The adapter measures its interval when a wake is captured and the bus measures the grant's
/// cooldown when the wake event is emitted, so with equal values ordinary scheduling jitter
/// between capture and emit could make the bus rate-limit a wake this adapter had already
/// accepted. Keeping the adapter-side interval strictly longer than the declared cooldown means
/// the adapter always drops a too-fast wake first, and the bus's own limit stays a second,
/// independent bound rather than the one that fires.
pub const WAKE_COOLDOWN_MARGIN: Duration = Duration::from_millis(25);

/// One captured audio clip held in process, never serialized and never emitted.
///
/// The bytes are shared behind an [`Arc`] so [`AudioClipStore::peek`] can hand out a cheap
/// clone without copying audio, while [`AudioClipStore::take`] still removes the entry and
/// makes the handle single use.
#[derive(Clone)]
pub struct AudioClip {
    /// Ephemeral handle id that appeared in the emitted `voice.wake@1` payload.
    pub handle_id: Uuid,
    /// Raw captured audio bytes. Never logged, never emitted, never written to disk.
    pub bytes: Arc<Vec<u8>>,
    /// Validated audio kind label, for example `pcm_s16le`.
    pub kind: String,
    /// Sample rate in Hz, within [`MIN_SAMPLE_RATE_HZ`]..=[`MAX_SAMPLE_RATE_HZ`].
    pub sample_rate_hz: u32,
    /// Channel count, within `1..=`[`MAX_CHANNELS`].
    pub channels: u8,
    /// Instant after which this clip must never be handed out again.
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for AudioClip {
    /// Renders the clip's shape only; the audio bytes are deliberately never printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioClip")
            .field("handle_id", &self.handle_id)
            .field("kind", &self.kind)
            .field("sample_rate_hz", &self.sample_rate_hz)
            .field("channels", &self.channels)
            .field("byte_len", &self.bytes.len())
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Bounded, expiring, single-use store of captured audio clips.
///
/// Every read prunes expired clips first, so an expired clip can never be handed out. When the
/// store is full the oldest clip is evicted, which keeps the memory ceiling fixed even if a
/// source produces wakes faster than the next pipeline stage redeems them.
pub struct AudioClipStore {
    clips: Mutex<VecDeque<AudioClip>>,
    max_clips: usize,
    max_clip_bytes: usize,
}

impl fmt::Debug for AudioClipStore {
    /// Renders the caps and the current clip count; audio bytes are never printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioClipStore")
            .field("clips", &self.clips.lock().len())
            .field("max_clips", &self.max_clips)
            .field("max_clip_bytes", &self.max_clip_bytes)
            .finish()
    }
}

impl AudioClipStore {
    /// Creates an empty store with `max_clips` in `1..=`[`MAX_CLIPS`] and `max_clip_bytes` in
    /// `1..=`[`MAX_CLIP_BYTES`].
    ///
    /// Rejects anything outside those ranges rather than silently clamping, so a
    /// misconfiguration is visible instead of quietly shrinking or removing the ceiling.
    pub fn new(max_clips: usize, max_clip_bytes: usize) -> VoiceResult<Self> {
        if !(1..=MAX_CLIPS).contains(&max_clips) {
            return Err(VoiceError::InvalidConfig(format!(
                "max_clips must be within 1..={MAX_CLIPS}"
            )));
        }
        if !(1..=MAX_CLIP_BYTES).contains(&max_clip_bytes) {
            return Err(VoiceError::InvalidConfig(format!(
                "max_clip_bytes must be within 1..={MAX_CLIP_BYTES}"
            )));
        }
        Ok(Self {
            clips: Mutex::new(VecDeque::new()),
            max_clips,
            max_clip_bytes,
        })
    }

    /// Validates and stores one clip, returning the handle that may be emitted.
    ///
    /// Validation rejects empty audio, audio larger than this store's `max_clip_bytes`, a
    /// `kind` outside `1..=`[`MAX_AUDIO_KIND_LEN`] characters of `[a-z0-9_]`, a sample rate
    /// outside [`MIN_SAMPLE_RATE_HZ`]..=[`MAX_SAMPLE_RATE_HZ`], a channel count outside
    /// `1..=`[`MAX_CHANNELS`], and a handle id that is already in use. `ttl` is clamped into
    /// [`MIN_CLIP_TTL`]..=[`MAX_CLIP_TTL`]. Expired clips are pruned first, then the oldest
    /// clip is evicted while the store is full.
    pub fn insert(
        &self,
        handle_id: Uuid,
        bytes: Vec<u8>,
        kind: &str,
        sample_rate_hz: u32,
        channels: u8,
        ttl: Duration,
    ) -> VoiceResult<AudioStreamHandle> {
        if bytes.is_empty() {
            return Err(VoiceError::InvalidPayload(
                "captured audio must not be empty".to_string(),
            ));
        }
        if bytes.len() > self.max_clip_bytes {
            return Err(VoiceError::InvalidPayload(format!(
                "captured audio of {} bytes exceeds this store's {} byte limit",
                bytes.len(),
                self.max_clip_bytes
            )));
        }
        if !is_valid_audio_kind(kind) {
            return Err(VoiceError::InvalidPayload(format!(
                "audio kind must be 1..={MAX_AUDIO_KIND_LEN} characters of [a-z0-9_]"
            )));
        }
        if !(MIN_SAMPLE_RATE_HZ..=MAX_SAMPLE_RATE_HZ).contains(&sample_rate_hz) {
            return Err(VoiceError::InvalidPayload(format!(
                "sample rate must be within {MIN_SAMPLE_RATE_HZ}..={MAX_SAMPLE_RATE_HZ} Hz"
            )));
        }
        if !(1..=MAX_CHANNELS).contains(&channels) {
            return Err(VoiceError::InvalidPayload(format!(
                "channel count must be within 1..={MAX_CHANNELS}"
            )));
        }

        let ttl = ttl.clamp(MIN_CLIP_TTL, MAX_CLIP_TTL);
        let now = Utc::now();
        let delta = chrono::Duration::from_std(ttl)
            .map_err(|_| VoiceError::InvalidConfig("clip ttl is out of range".to_string()))?;
        let expires_at = now.checked_add_signed(delta).ok_or_else(|| {
            VoiceError::InvalidConfig("clip expiry overflows the clock".to_string())
        })?;

        let handle = AudioStreamHandle {
            handle_id,
            kind: kind.to_string(),
            sample_rate_hz,
            channels,
            expires_at,
        };
        handle.validate()?;

        let mut clips = self.clips.lock();
        prune_expired_locked(&mut clips, now);
        if clips.iter().any(|clip| clip.handle_id == handle_id) {
            return Err(VoiceError::InvalidPayload(
                "clip handle id is already in use".to_string(),
            ));
        }
        while clips.len() >= self.max_clips {
            clips.pop_front();
        }
        clips.push_back(AudioClip {
            handle_id,
            bytes: Arc::new(bytes),
            kind: handle.kind.clone(),
            sample_rate_hz,
            channels,
            expires_at,
        });
        Ok(handle)
    }

    /// Removes and returns the clip for `handle_id`, making the handle single use.
    ///
    /// Expired clips are pruned first, so this never returns one. Returns `None` when the
    /// handle is unknown, already redeemed or expired.
    pub fn take(&self, handle_id: Uuid) -> Option<AudioClip> {
        let now = Utc::now();
        let mut clips = self.clips.lock();
        prune_expired_locked(&mut clips, now);
        let index = clips.iter().position(|clip| clip.handle_id == handle_id)?;
        clips.remove(index)
    }

    /// Returns a clone of the clip for `handle_id` without removing it.
    ///
    /// Expired clips are pruned first, so this never returns one. Prefer
    /// [`AudioClipStore::take`] wherever a clip is consumed, so a handle stays single use.
    pub fn peek(&self, handle_id: Uuid) -> Option<AudioClip> {
        let now = Utc::now();
        let mut clips = self.clips.lock();
        prune_expired_locked(&mut clips, now);
        let index = clips.iter().position(|clip| clip.handle_id == handle_id)?;
        clips.get(index).cloned()
    }

    /// Removes every clip whose expiry is at or before `now` and returns how many went.
    pub fn prune_expired(&self, now: DateTime<Utc>) -> usize {
        let mut clips = self.clips.lock();
        prune_expired_locked(&mut clips, now)
    }

    /// Returns the number of live clips, after pruning anything already expired.
    pub fn len(&self) -> usize {
        let now = Utc::now();
        let mut clips = self.clips.lock();
        prune_expired_locked(&mut clips, now);
        clips.len()
    }

    /// Returns `true` when no live clip is stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the per-clip byte limit this store enforces.
    pub fn max_clip_bytes(&self) -> usize {
        self.max_clip_bytes
    }

    /// Returns the clip count limit this store enforces.
    pub fn max_clips(&self) -> usize {
        self.max_clips
    }
}

/// Drops every clip that expired at or before `now`, returning how many were removed.
fn prune_expired_locked(clips: &mut VecDeque<AudioClip>, now: DateTime<Utc>) -> usize {
    let before = clips.len();
    clips.retain(|clip| clip.expires_at > now);
    before.saturating_sub(clips.len())
}

/// Returns `true` when `kind` is 1..=[`MAX_AUDIO_KIND_LEN`] bytes of `[a-z0-9_]`.
///
/// The allowlist is deliberately tiny: an audio kind is a label this adapter chose, never a
/// string a device or a network peer supplied verbatim.
fn is_valid_audio_kind(kind: &str) -> bool {
    !kind.is_empty()
        && kind.len() <= MAX_AUDIO_KIND_LEN
        && kind
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// One wake word as reported by a [`WakeSource`], with the audio still attached.
///
/// This type never crosses the bus: the satellite validates it, moves the audio into an
/// [`AudioClipStore`] and emits only the handle.
#[derive(Clone)]
pub struct CapturedWake {
    /// Wake word the source heard, for example `hey totem`.
    pub wake_word: String,
    /// Raw captured audio bytes. Never logged, never emitted.
    pub audio: Vec<u8>,
    /// Audio kind label, for example `pcm_s16le`.
    pub kind: String,
    /// Sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Channel count.
    pub channels: u8,
    /// Speaker claim the source reported; unverified unless the source authenticated someone.
    pub speaker: SpeakerClaim,
    /// When the source detected the wake word (the source's own clock, untrusted).
    pub detected_at: DateTime<Utc>,
}

impl fmt::Debug for CapturedWake {
    /// Renders the wake's numeric shape only.
    ///
    /// The audio bytes are never printed, and neither are `wake_word`, `kind` or `speaker`,
    /// because a `CapturedWake` may be rendered before [`CapturedWake::validate`] has run and
    /// those strings are attacker-influenced.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapturedWake")
            .field("byte_len", &self.audio.len())
            .field("sample_rate_hz", &self.sample_rate_hz)
            .field("channels", &self.channels)
            .field("detected_at", &self.detected_at)
            .finish()
    }
}

impl CapturedWake {
    /// Validates every field that came from the source.
    ///
    /// Rejects a wake word that is not a valid label of at most [`MAX_WAKE_WORD_LEN`] bytes,
    /// empty audio, audio larger than [`MAX_CLIP_BYTES`], a `kind` outside the `[a-z0-9_]`
    /// allowlist, a sample rate outside [`MIN_SAMPLE_RATE_HZ`]..=[`MAX_SAMPLE_RATE_HZ`], a
    /// channel count outside `1..=`[`MAX_CHANNELS`], and an invalid [`SpeakerClaim`].
    pub fn validate(&self) -> VoiceResult<()> {
        if !is_valid_label(&self.wake_word) || self.wake_word.len() > MAX_WAKE_WORD_LEN {
            return Err(VoiceError::InvalidPayload(format!(
                "wake word must be a valid label of at most {MAX_WAKE_WORD_LEN} bytes"
            )));
        }
        if self.audio.is_empty() {
            return Err(VoiceError::InvalidPayload(
                "captured audio must not be empty".to_string(),
            ));
        }
        if self.audio.len() > MAX_CLIP_BYTES {
            return Err(VoiceError::InvalidPayload(format!(
                "captured audio must be at most {MAX_CLIP_BYTES} bytes"
            )));
        }
        if !is_valid_audio_kind(&self.kind) {
            return Err(VoiceError::InvalidPayload(format!(
                "audio kind must be 1..={MAX_AUDIO_KIND_LEN} characters of [a-z0-9_]"
            )));
        }
        if !(MIN_SAMPLE_RATE_HZ..=MAX_SAMPLE_RATE_HZ).contains(&self.sample_rate_hz) {
            return Err(VoiceError::InvalidPayload(format!(
                "sample rate must be within {MIN_SAMPLE_RATE_HZ}..={MAX_SAMPLE_RATE_HZ} Hz"
            )));
        }
        if !(1..=MAX_CHANNELS).contains(&self.channels) {
            return Err(VoiceError::InvalidPayload(format!(
                "channel count must be within 1..={MAX_CHANNELS}"
            )));
        }
        self.speaker.validate()
    }
}

/// Source of wake words for a satellite: a microphone, a test script, or anything else.
///
/// Implementations must never block shutdown: the satellite races every call against its
/// shutdown channel, but an implementation that holds a lock or a device across the await
/// would still delay a stop.
#[async_trait]
pub trait WakeSource: Send + Sync + 'static {
    /// Resolves when the next wake is captured, or `Ok(None)` when the source is finished.
    async fn next_wake(&self, shutdown: watch::Receiver<bool>)
        -> VoiceResult<Option<CapturedWake>>;
}

/// Deterministic in-memory [`WakeSource`] for tests and scripted demos.
///
/// Wakes are handed out in insertion order and the source reports `Ok(None)` as soon as it is
/// empty, so it is finite by construction and can never stall a satellite loop.
pub struct ScriptedWakeSource {
    wakes: Mutex<VecDeque<CapturedWake>>,
}

impl fmt::Debug for ScriptedWakeSource {
    /// Renders the queued wake count only; queued audio is never printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptedWakeSource")
            .field("queued", &self.wakes.lock().len())
            .finish()
    }
}

impl ScriptedWakeSource {
    /// Maximum number of wakes that may be queued at once.
    pub const MAX_QUEUED: usize = 64;

    /// Creates an empty source.
    pub fn new() -> Self {
        Self {
            wakes: Mutex::new(VecDeque::new()),
        }
    }

    /// Creates a source pre-loaded with `wakes`, preserving their order.
    ///
    /// Rejects more than [`ScriptedWakeSource::MAX_QUEUED`] wakes and rejects any wake that
    /// fails [`CapturedWake::validate`], so a scripted source can never feed invalid data into
    /// the pipeline.
    pub fn with_wakes(wakes: Vec<CapturedWake>) -> VoiceResult<Self> {
        if wakes.len() > Self::MAX_QUEUED {
            return Err(VoiceError::InvalidConfig(format!(
                "at most {} scripted wakes may be queued",
                Self::MAX_QUEUED
            )));
        }
        let source = Self::new();
        for wake in wakes {
            source.push(wake)?;
        }
        Ok(source)
    }

    /// Validates `wake` and appends it to the queue.
    ///
    /// Rejects an invalid wake and rejects a push that would exceed
    /// [`ScriptedWakeSource::MAX_QUEUED`].
    pub fn push(&self, wake: CapturedWake) -> VoiceResult<()> {
        wake.validate()?;
        let mut wakes = self.wakes.lock();
        if wakes.len() >= Self::MAX_QUEUED {
            return Err(VoiceError::InvalidConfig(format!(
                "at most {} scripted wakes may be queued",
                Self::MAX_QUEUED
            )));
        }
        wakes.push_back(wake);
        Ok(())
    }

    /// Returns the number of queued wakes.
    pub fn len(&self) -> usize {
        self.wakes.lock().len()
    }

    /// Returns `true` when no wake is queued.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Creates an empty [`ScriptedWakeSource`].
impl Default for ScriptedWakeSource {
    /// Returns [`ScriptedWakeSource::new`].
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl WakeSource for ScriptedWakeSource {
    /// Pops the oldest queued wake, or resolves `Ok(None)` once the queue is empty.
    ///
    /// Never awaits, so a satellite loop can always stop immediately.
    async fn next_wake(
        &self,
        _shutdown: watch::Receiver<bool>,
    ) -> VoiceResult<Option<CapturedWake>> {
        let next = { self.wakes.lock().pop_front() };
        Ok(next)
    }
}

/// Configuration of one voice satellite Thing.
#[derive(Clone, Debug)]
pub struct VoiceSatelliteConfig {
    /// Mounted path of the satellite Thing, for example
    /// `/home/rooms/kitchen/voice_satellite`.
    pub path: String,
    /// Room this satellite listens in, for example `kitchen`.
    pub room: String,
    /// Wake word this satellite listens for, for example `hey totem`.
    pub wake_word: String,
    /// Path glob where `voice.reply@1` is observed.
    ///
    /// The text-to-speech stage emits its reply on a Thing **it owns** (Invariant 1, the
    /// owner-fact rule), so a reply never lands on this satellite's own path. This glob names
    /// where replies are observed — typically the text-to-speech adapter's owned prefix — and
    /// only a reply whose [`VoiceReply::satellite_path`] names this satellite is recorded.
    /// Defaults to this satellite's own path.
    pub reply_glob: String,
    /// Time-to-live of every clip this satellite stores.
    pub clip_ttl: Duration,
    /// Maximum number of clips this satellite keeps in memory.
    pub max_clips: usize,
    /// Maximum size in bytes of one clip this satellite keeps in memory.
    pub max_clip_bytes: usize,
    /// Minimum interval between two accepted wakes. A wake that arrives sooner is dropped with
    /// a warning; `Duration::ZERO` disables the limit. Must be at most
    /// [`MAX_MIN_WAKE_INTERVAL`].
    pub min_wake_interval: Duration,
}

impl VoiceSatelliteConfig {
    /// Creates a configuration with the default clip policy.
    ///
    /// Defaults are a 30 second clip TTL, 8 clips, 4 MiB per clip and a
    /// [`DEFAULT_MIN_WAKE_INTERVAL`] minimum interval between wakes. The result is validated
    /// before it is returned. A satellite never reports a default speaker: whatever claim its
    /// source reported is downgraded to unverified before it is emitted.
    pub fn new(
        path: impl Into<String>,
        room: impl Into<String>,
        wake_word: impl Into<String>,
    ) -> VoiceResult<Self> {
        let path = path.into();
        let config = Self {
            reply_glob: path.clone(),
            path,
            room: room.into(),
            wake_word: wake_word.into(),
            clip_ttl: DEFAULT_CLIP_TTL,
            max_clips: DEFAULT_MAX_CLIPS,
            max_clip_bytes: DEFAULT_MAX_CLIP_BYTES,
            min_wake_interval: DEFAULT_MIN_WAKE_INTERVAL,
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the path glob where `voice.reply@1` is observed and re-validates the configuration.
    ///
    /// The text-to-speech stage emits replies on its own Thing, so this is normally that
    /// adapter's owned prefix. A reply is still only recorded when its
    /// [`VoiceReply::satellite_path`] names this satellite.
    pub fn with_reply_glob(mut self, glob: impl Into<String>) -> VoiceResult<Self> {
        self.reply_glob = glob.into();
        self.validate()?;
        Ok(self)
    }

    /// Sets the clip time-to-live and re-validates the configuration.
    pub fn with_clip_ttl(mut self, ttl: Duration) -> VoiceResult<Self> {
        self.clip_ttl = ttl;
        self.validate()?;
        Ok(self)
    }

    /// Sets both clip limits and re-validates the configuration.
    pub fn with_clip_limits(
        mut self,
        max_clips: usize,
        max_clip_bytes: usize,
    ) -> VoiceResult<Self> {
        self.max_clips = max_clips;
        self.max_clip_bytes = max_clip_bytes;
        self.validate()?;
        Ok(self)
    }

    /// Sets the minimum interval between two accepted wakes and re-validates the configuration.
    ///
    /// `Duration::ZERO` disables the adapter-side limit; the grant-side cooldown is then
    /// omitted too, so nothing rate-limits wakes. A non-zero value is also the grant's declared
    /// cooldown, and the adapter enforces a strictly longer interval — that value plus
    /// [`WAKE_COOLDOWN_MARGIN`] — because it measures at capture while the bus measures at emit.
    pub fn with_min_wake_interval(mut self, interval: Duration) -> VoiceResult<Self> {
        self.min_wake_interval = interval;
        self.validate()?;
        Ok(self)
    }

    /// Validates the path, the room, the wake word, both clip limits, the TTL and the minimum
    /// wake interval.
    pub fn validate(&self) -> VoiceResult<()> {
        Path::new(self.path.as_str()).map_err(VoiceError::Core)?;
        PathGlob::new(self.reply_glob.as_str()).map_err(VoiceError::Core)?;
        if !is_valid_room(&self.room) {
            return Err(VoiceError::InvalidConfig(
                "room must be a valid room label".to_string(),
            ));
        }
        if !is_valid_label(&self.wake_word) || self.wake_word.len() > MAX_WAKE_WORD_LEN {
            return Err(VoiceError::InvalidConfig(format!(
                "wake word must be a valid label of at most {MAX_WAKE_WORD_LEN} bytes"
            )));
        }
        if !(MIN_CLIP_TTL..=MAX_CLIP_TTL).contains(&self.clip_ttl) {
            return Err(VoiceError::InvalidConfig(format!(
                "clip_ttl must be within {MIN_CLIP_TTL:?}..={MAX_CLIP_TTL:?}"
            )));
        }
        if !(1..=MAX_CLIPS).contains(&self.max_clips) {
            return Err(VoiceError::InvalidConfig(format!(
                "max_clips must be within 1..={MAX_CLIPS}"
            )));
        }
        if !(1..=MAX_CLIP_BYTES).contains(&self.max_clip_bytes) {
            return Err(VoiceError::InvalidConfig(format!(
                "max_clip_bytes must be within 1..={MAX_CLIP_BYTES}"
            )));
        }
        if self.min_wake_interval > MAX_MIN_WAKE_INTERVAL {
            return Err(VoiceError::InvalidConfig(format!(
                "min_wake_interval must be at most {MAX_MIN_WAKE_INTERVAL:?}"
            )));
        }
        Ok(())
    }

    /// Returns the prefix this satellite owns: its **own** path.
    ///
    /// A satellite must not be able to emit on, or replace the hardware of, anything outside
    /// itself, so it never claims a room or a home directory as its own. `totem_adapter_sdk::totem_core::Path::
    /// is_under` is inclusive and the SDK's owned glob `{prefix}/**` matches the prefix
    /// itself, so this is exactly the scope the manifest needs.
    pub fn owned_prefix(&self) -> VoiceResult<String> {
        let parsed = Path::new(self.path.as_str()).map_err(VoiceError::Core)?;
        if parsed.as_str() == "/" {
            return Err(VoiceError::InvalidConfig(
                "the root path is not a valid satellite path".to_string(),
            ));
        }
        Ok(parsed.as_str().to_string())
    }
}

/// Shared state of a running satellite: its clip store, its wake source, its configuration and
/// a bounded log of the replies it was asked to speak.
pub struct VoiceSatelliteState {
    /// Bounded in-process audio store; the only place captured audio lives.
    pub clips: Arc<AudioClipStore>,
    /// Source of wake words.
    pub source: Arc<dyn WakeSource>,
    /// Validated satellite configuration.
    pub config: VoiceSatelliteConfig,
    /// Bounded log of spoken replies, oldest first, capped at [`MAX_SPOKEN_REPLIES`].
    spoken: Mutex<VecDeque<VoiceReply>>,
}

impl VoiceSatelliteState {
    /// Returns a snapshot of the bounded spoken-reply log, oldest first.
    pub fn spoken_replies(&self) -> Vec<VoiceReply> {
        self.spoken.lock().iter().cloned().collect()
    }

    /// Returns how many replies are currently in the spoken-reply log.
    pub fn spoken_count(&self) -> usize {
        self.spoken.lock().len()
    }

    /// Appends one validated reply, dropping the oldest beyond [`MAX_SPOKEN_REPLIES`].
    fn record_reply(&self, reply: VoiceReply) {
        let mut spoken = self.spoken.lock();
        while spoken.len() >= MAX_SPOKEN_REPLIES {
            spoken.pop_front();
        }
        spoken.push_back(reply);
    }
}

/// Stage 1 adapter: turns locally detected wake words into `voice.wake@1` Facts.
pub struct VoiceSatellite {
    config: VoiceSatelliteConfig,
    clips: Arc<AudioClipStore>,
    source: Arc<dyn WakeSource>,
}

impl VoiceSatellite {
    /// Validates `config` and builds the satellite with a clip store sized by that config.
    pub fn new(config: VoiceSatelliteConfig, source: Arc<dyn WakeSource>) -> VoiceResult<Self> {
        config.validate()?;
        let clips = AudioClipStore::new(config.max_clips, config.max_clip_bytes)?;
        Ok(Self {
            config,
            clips: Arc::new(clips),
            source,
        })
    }

    /// Returns the shared clip store, so an in-process stage can redeem a handle.
    pub fn clips(&self) -> Arc<AudioClipStore> {
        Arc::clone(&self.clips)
    }

    /// Returns the validated configuration.
    pub fn config(&self) -> &VoiceSatelliteConfig {
        &self.config
    }

    /// Builds the runnable adapter: one Thing, one wake loop and one reply loop.
    ///
    /// The manifest declares [`PrincipalKind::ExternalUntrusted`] (Invariant 9), no network
    /// egress and no secret, registers only the one schema this adapter emits (`voice.wake@1`),
    /// emits `voice.wake@1` on its own path, and receives `voice.reply@1` on
    /// [`VoiceSatelliteConfig::reply_glob`] only. It never declares an `Emit` grant for
    /// `voice.reply@1` and never registers it: an `ExternalUntrusted` adapter needs no
    /// `RegisterSchema` grant for a schema it only parses, and [`crate::tts`] — the only stage
    /// that emits a reply — registers it. The `voice.wake@1` `Emit` grant carries a `max_rate`
    /// cooldown derived from [`VoiceSatelliteConfig::min_wake_interval`]. Both loops race every
    /// await against shutdown, so stopping the adapter is never delayed.
    pub fn build(self) -> VoiceResult<AdapterApp<VoiceSatelliteState>> {
        let owned_prefix = self.config.owned_prefix()?;
        let reply_glob = self.config.reply_glob.clone();
        let state = VoiceSatelliteState {
            clips: Arc::clone(&self.clips),
            source: Arc::clone(&self.source),
            config: self.config.clone(),
            spoken: Mutex::new(VecDeque::new()),
        };

        let principal = PrincipalId::new("/adapters/totem-adapter-voice-satellite")
            .map_err(VoiceError::Core)?;
        let owned_glob = PathGlob::new(format!("{owned_prefix}/**")).map_err(VoiceError::Core)?;

        let mut builder = AdapterApp::builder("totem-adapter-voice-satellite", owned_prefix.as_str())
            .map_err(VoiceError::Sdk)?
            .principal_kind(PrincipalKind::ExternalUntrusted)
            .egress_none()
            .register_schema(voice_wake_schema())
            .emit_schema(voice_wake())
            .allow_receive(reply_glob.as_str(), SchemaPattern::Exact(voice_reply()))
            .map_err(VoiceError::Sdk)?
            .mount_thing(self.config.path.as_str(), vec![voice_wake()], Vec::new())
            .map_err(VoiceError::Sdk)?
            .with_state(state);

        if !self.config.min_wake_interval.is_zero() {
            let cooldown_ms = u64::try_from(self.config.min_wake_interval.as_millis())
                .unwrap_or(MAX_MIN_WAKE_INTERVAL.as_millis() as u64)
                .max(1);
            builder = builder.grant(
                Grant::new(
                    principal,
                    BusAction::Emit,
                    GrantTarget::PathGlob(owned_glob),
                    SchemaPattern::Exact(voice_wake()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                )
                .with_constraints(GrantConstraints {
                    max_rate: Some(RateLimit {
                        max_events: WAKE_RATE_BURST,
                        window_ms: WAKE_RATE_WINDOW_MS,
                        cooldown_ms: Some(cooldown_ms),
                    }),
                    ..GrantConstraints::default()
                }),
            );
        }

        let builder = builder.on_run(move |rt| {
            let glob = reply_glob.clone();
            async move { run_reply_loop(rt, glob).await }
        });
        let builder = builder.on_run(|rt| async move { run_wake_loop(rt).await });

        builder.build().map_err(VoiceError::Sdk)
    }
}

/// Validates one captured wake, stores its audio out of band and emits `voice.wake@1`.
///
/// Nothing is emitted when any validation fails, so a malformed wake can never reach the bus.
/// The clip is inserted before the event is validated; an event that then fails validation
/// leaves an unredeemable clip behind that simply expires, and an event the bus refuses has its
/// clip taken straight back out of the store so a rejected wake never leaves orphaned audio
/// behind.
///
/// The speaker claim is **downgraded to unverified** here, whatever the source reported: this
/// adapter is registered `ExternalUntrusted` and cannot authenticate anybody, so a `Verified`
/// claim in a payload it received is an assertion by an untrusted party about itself. The
/// claimed principal is kept as data so a downstream stage can see who was claimed.
fn emit_wake(
    thing: &ThingHandle,
    clips: &AudioClipStore,
    config: &VoiceSatelliteConfig,
    wake: CapturedWake,
) -> VoiceResult<()> {
    wake.validate()?;
    let CapturedWake {
        wake_word,
        audio,
        kind,
        sample_rate_hz,
        channels,
        speaker,
        detected_at,
    } = wake;
    let speaker = untrusted_speaker_claim(speaker);

    let handle = clips.insert(
        Uuid::now_v7(),
        audio,
        kind.as_str(),
        sample_rate_hz,
        channels,
        config.clip_ttl,
    )?;

    let event = VoiceWake {
        wake_id: Uuid::now_v7(),
        room: config.room.clone(),
        wake_word,
        audio: handle.clone(),
        speaker,
        detected_at,
    };
    event.validate()?;

    let payload = serde_json::to_value(&event).map_err(|err| {
        VoiceError::InvalidPayload(format!("voice.wake@1 payload could not be encoded: {err}"))
    })?;
    if let Err(err) = thing.emit(voice_wake(), payload) {
        // The bus refused the wake (a rate limit, a revoked grant): no event carries this handle,
        // so the audio must not stay in the store waiting to be redeemed.
        let _ = clips.take(handle.handle_id);
        return Err(VoiceError::Sdk(err));
    }
    Ok(())
}

/// Downgrades any `Verified` speaker claim to `Unverified`, keeping the claimed principal.
///
/// A satellite is an `ExternalUntrusted` principal; verification must come from a separate
/// trusted verifier adapter, never from a field in the wake this adapter captured.
fn untrusted_speaker_claim(claim: SpeakerClaim) -> SpeakerClaim {
    if claim.trust == SpeakerTrust::Unverified {
        return claim;
    }
    SpeakerClaim {
        claimed_principal: claim.claimed_principal,
        trust: SpeakerTrust::Unverified,
        confidence: claim.confidence,
    }
}

/// Waits `ERROR_BACKOFF_MS`, returning `true` as soon as shutdown is signalled.
async fn backoff_or_shutdown(shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_millis(ERROR_BACKOFF_MS)) => false,
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
    }
}

/// Wake loop: capture, validate, store out of band, emit; repeat until shutdown or until the
/// source reports that it is finished.
///
/// A wake that arrives less than [`VoiceSatelliteConfig::min_wake_interval`] plus
/// [`WAKE_COOLDOWN_MARGIN`] after the previous accepted one is dropped with a warning and never
/// stored or emitted, so one noisy or hostile source cannot drive unbounded speech-to-text,
/// intent and synthesis work. The margin keeps this adapter-side bound strictly longer than the
/// grant cooldown the bus enforces at emit time, so the adapter — not the bus — is what drops a
/// too-fast wake, and an accepted wake is not rejected after its audio has been captured.
async fn run_wake_loop(rt: AdapterRuntime<VoiceSatelliteState>) -> SdkResult<()> {
    let state = rt.state_arc();
    let clips = Arc::clone(&state.clips);
    let source = Arc::clone(&state.source);
    let config = state.config.clone();
    let accepted_interval = config.min_wake_interval.saturating_add(WAKE_COOLDOWN_MARGIN);

    let Some(thing) = rt.thing(config.path.as_str()) else {
        return Err(SdkError::Protocol(format!(
            "voice satellite thing '{}' is not mounted",
            config.path
        )));
    };

    let mut shutdown = rt.shutdown();
    let mut last_accepted: Option<tokio::time::Instant> = None;
    loop {
        if *shutdown.borrow() {
            break;
        }
        let captured = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                // A change notification that is not a stop: re-check and keep listening.
                None
            }
            result = source.next_wake(rt.shutdown()) => Some(result),
        };
        let Some(captured) = captured else {
            continue;
        };

        match captured {
            Ok(Some(wake)) => {
                let now = tokio::time::Instant::now();
                if let (Some(last), false) = (last_accepted, accepted_interval.is_zero()) {
                    if now.saturating_duration_since(last) < accepted_interval {
                        tracing::warn!(
                            path = %config.path,
                            "dropping a wake that arrived inside the minimum wake interval"
                        );
                        continue;
                    }
                }
                last_accepted = Some(now);
                if let Err(err) = emit_wake(&thing, &clips, &config, wake) {
                    tracing::warn!(
                        path = %config.path,
                        error = ?err,
                        "rejected a captured wake; no event was emitted"
                    );
                    if backoff_or_shutdown(&mut shutdown).await {
                        break;
                    }
                }
            }
            Ok(None) => {
                tracing::debug!(path = %config.path, "wake source is finished");
                break;
            }
            Err(err) => {
                tracing::warn!(path = %config.path, error = ?err, "wake source failed");
                if backoff_or_shutdown(&mut shutdown).await {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Reply loop: observe `voice.reply@1` on this satellite's own path and record each valid reply
/// in the bounded spoken-reply log.
async fn run_reply_loop(
    rt: AdapterRuntime<VoiceSatelliteState>,
    reply_glob: String,
) -> SdkResult<()> {
    let state = rt.state_arc();
    let subscription = rt.subscribe_observer(
        reply_glob.as_str(),
        SchemaPattern::Exact(voice_reply()),
        DeliveryClass::Latest {
            capacity: MAX_SPOKEN_REPLIES,
        },
    )?;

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
            delivery = subscription.recv() => {
                let Some(delivery) = delivery else {
                    break;
                };
                handle_reply_event(&state, &delivery.event);
                if let Some(ack) = delivery.ack {
                    ack.ack();
                }
            }
        }
    }
    Ok(())
}

/// Parses and validates one delivered `voice.reply@1` payload, recording it when it is sound.
///
/// A malformed or invalid payload is warned about and skipped; it never stops the loop and
/// never enters the spoken-reply log. A reply addressed to a **different** satellite is skipped
/// too: replies are emitted on the text-to-speech adapter's own Thing (Invariant 1, the
/// owner-fact rule), so this satellite may observe replies meant for another room and must only
/// speak its own. When the reply carries an audio handle, the clip is redeemed with
/// [`AudioClipStore::take`] as the reply is recorded, so synthesised speech is not left sitting
/// in the shared store forever.
fn handle_reply_event(state: &VoiceSatelliteState, event: &Event) {
    // The deserialiser error is deliberately not logged: for a `from_value` failure it can quote a
    // fragment of the untrusted payload, which is the very reply text that must never be logged.
    let reply: VoiceReply = match serde_json::from_value(event.payload.clone()) {
        Ok(reply) => reply,
        Err(_) => {
            tracing::warn!(
                path = %event.path,
                "discarding a voice.reply@1 payload that did not match the schema"
            );
            return;
        }
    };
    if let Err(err) = reply.validate() {
        tracing::warn!(
            path = %event.path,
            error = ?err,
            "discarding an invalid voice.reply@1 payload"
        );
        return;
    }
    if reply.satellite_path != state.config.path {
        tracing::debug!(
            path = %event.path,
            "ignoring a voice.reply@1 addressed to another satellite"
        );
        return;
    }
    if let Some(audio) = &reply.audio {
        if state.clips.take(audio.handle_id).is_none() {
            tracing::debug!(
                path = %event.path,
                "the reply's audio clip was already redeemed or expired"
            );
        }
    }
    state.record_reply(reply);
}

#[cfg(test)]
mod tests {
    use totem_adapter_sdk::totem_core::Adapter;

    use super::*;

    fn sample_wake() -> CapturedWake {
        CapturedWake {
            wake_word: "hey".to_string(),
            audio: vec![0_u8; 64],
            kind: "pcm_s16le".to_string(),
            sample_rate_hz: 16_000,
            channels: 1,
            speaker: SpeakerClaim::unverified(),
            detected_at: Utc::now(),
        }
    }

    fn sample_config() -> VoiceSatelliteConfig {
        VoiceSatelliteConfig::new("/home/rooms/kitchen/voice_satellite", "kitchen", "hey")
            .expect("sample satellite config is valid")
    }

    fn store(max_clips: usize, max_clip_bytes: usize) -> AudioClipStore {
        AudioClipStore::new(max_clips, max_clip_bytes).expect("store caps are in range")
    }

    #[test]
    fn clip_store_rejects_out_of_range_caps() {
        assert!(AudioClipStore::new(0, 16).is_err());
        assert!(AudioClipStore::new(MAX_CLIPS + 1, 16).is_err());
        assert!(AudioClipStore::new(1, 0).is_err());
        assert!(AudioClipStore::new(1, MAX_CLIP_BYTES + 1).is_err());
        assert!(AudioClipStore::new(MAX_CLIPS, MAX_CLIP_BYTES).is_ok());
    }

    #[test]
    fn clip_store_evicts_the_oldest_clip_when_full() {
        let clips = store(2, 1024);
        let first = Uuid::now_v7();
        let second = Uuid::now_v7();
        let third = Uuid::now_v7();
        for id in [first, second, third] {
            clips
                .insert(id, vec![1_u8; 8], "pcm_s16le", 16_000, 1, MIN_CLIP_TTL)
                .expect("clip is valid");
        }
        assert_eq!(clips.len(), 2);
        assert_eq!(clips.max_clips(), 2);
        assert_eq!(clips.max_clip_bytes(), 1024);
        assert!(clips.peek(first).is_none());
        assert!(clips.peek(second).is_some());
        assert!(clips.peek(third).is_some());
    }

    #[test]
    fn clip_store_prunes_expired_clips_and_never_hands_one_out() {
        let clips = store(4, 1024);
        let id = Uuid::now_v7();
        clips
            .insert(id, vec![1_u8; 8], "pcm_s16le", 16_000, 1, MIN_CLIP_TTL)
            .expect("clip is valid");
        assert_eq!(clips.len(), 1);

        let later = Utc::now() + chrono::Duration::seconds(60);
        assert_eq!(clips.prune_expired(later), 1);
        assert!(clips.is_empty());
        assert!(clips.peek(id).is_none());
        assert!(clips.take(id).is_none());
    }

    #[test]
    fn clip_store_take_is_single_use() {
        let clips = store(4, 1024);
        let id = Uuid::now_v7();
        clips
            .insert(id, vec![7_u8; 16], "pcm_s16le", 16_000, 1, MIN_CLIP_TTL)
            .expect("clip is valid");

        let clip = clips.take(id).expect("clip is present");
        assert_eq!(clip.handle_id, id);
        assert_eq!(clip.bytes.len(), 16);
        assert_eq!(clip.kind, "pcm_s16le");
        assert!(clips.take(id).is_none());
        assert!(clips.is_empty());
    }

    #[test]
    fn clip_store_insert_rejects_invalid_input() {
        let clips = store(4, 32);
        let ttl = MIN_CLIP_TTL;

        assert!(clips
            .insert(Uuid::now_v7(), Vec::new(), "pcm_s16le", 16_000, 1, ttl)
            .is_err());
        assert!(clips
            .insert(Uuid::now_v7(), vec![0_u8; 33], "pcm_s16le", 16_000, 1, ttl)
            .is_err());
        assert!(clips
            .insert(Uuid::now_v7(), vec![0_u8; 8], "", 16_000, 1, ttl)
            .is_err());
        assert!(clips
            .insert(Uuid::now_v7(), vec![0_u8; 8], "PCM", 16_000, 1, ttl)
            .is_err());
        assert!(clips
            .insert(Uuid::now_v7(), vec![0_u8; 8], "pcm/s16le", 16_000, 1, ttl)
            .is_err());
        assert!(clips
            .insert(
                Uuid::now_v7(),
                vec![0_u8; 8],
                "a".repeat(MAX_AUDIO_KIND_LEN + 1).as_str(),
                16_000,
                1,
                ttl
            )
            .is_err());
        assert!(clips
            .insert(Uuid::now_v7(), vec![0_u8; 8], "pcm_s16le", 4_000, 1, ttl)
            .is_err());
        assert!(clips
            .insert(
                Uuid::now_v7(),
                vec![0_u8; 8],
                "pcm_s16le",
                MAX_SAMPLE_RATE_HZ + 1,
                1,
                ttl
            )
            .is_err());
        assert!(clips
            .insert(Uuid::now_v7(), vec![0_u8; 8], "pcm_s16le", 16_000, 0, ttl)
            .is_err());
        assert!(clips
            .insert(
                Uuid::now_v7(),
                vec![0_u8; 8],
                "pcm_s16le",
                16_000,
                MAX_CHANNELS + 1,
                ttl
            )
            .is_err());

        let duplicate = Uuid::now_v7();
        assert!(clips
            .insert(duplicate, vec![0_u8; 8], "pcm_s16le", 16_000, 1, ttl)
            .is_ok());
        assert!(clips
            .insert(duplicate, vec![0_u8; 8], "pcm_s16le", 16_000, 1, ttl)
            .is_err());
        assert_eq!(clips.len(), 1);
    }

    #[test]
    fn clip_store_clamps_the_ttl_into_its_documented_range() {
        let clips = store(4, 1024);
        let before = Utc::now();

        let short = clips
            .insert(
                Uuid::now_v7(),
                vec![0_u8; 8],
                "pcm_s16le",
                16_000,
                1,
                Duration::from_millis(1),
            )
            .expect("clip is valid");
        assert!(short.expires_at >= before + chrono::Duration::seconds(5));

        let long = clips
            .insert(
                Uuid::now_v7(),
                vec![0_u8; 8],
                "pcm_s16le",
                16_000,
                1,
                Duration::from_secs(3_600),
            )
            .expect("clip is valid");
        let after = Utc::now();
        assert!(long.expires_at <= after + chrono::Duration::seconds(300));
    }

    #[test]
    fn captured_wake_validation_accepts_a_well_formed_wake() {
        assert!(sample_wake().validate().is_ok());
    }

    #[test]
    fn captured_wake_validation_rejects_bad_input() {
        let mut wake = sample_wake();
        wake.audio = Vec::new();
        assert!(wake.validate().is_err());

        let mut wake = sample_wake();
        wake.audio = vec![0_u8; MAX_CLIP_BYTES + 1];
        assert!(wake.validate().is_err());

        let mut wake = sample_wake();
        wake.wake_word = String::new();
        assert!(wake.validate().is_err());

        let mut wake = sample_wake();
        wake.wake_word = "hey\u{7}totem".to_string();
        assert!(wake.validate().is_err());

        let mut wake = sample_wake();
        wake.wake_word = "a".repeat(MAX_WAKE_WORD_LEN + 1);
        assert!(wake.validate().is_err());

        let mut wake = sample_wake();
        wake.kind = "PCM".to_string();
        assert!(wake.validate().is_err());

        let mut wake = sample_wake();
        wake.sample_rate_hz = MIN_SAMPLE_RATE_HZ - 1;
        assert!(wake.validate().is_err());

        let mut wake = sample_wake();
        wake.channels = 0;
        assert!(wake.validate().is_err());
    }

    #[test]
    fn config_validation_rejects_bad_configuration() {
        assert!(sample_config().validate().is_ok());

        let mut config = sample_config();
        config.path = "not-an-absolute-path".to_string();
        assert!(config.validate().is_err());

        let mut config = sample_config();
        config.room = String::new();
        assert!(config.validate().is_err());

        let mut config = sample_config();
        config.wake_word = String::new();
        assert!(config.validate().is_err());

        let mut config = sample_config();
        config.wake_word = "a".repeat(MAX_WAKE_WORD_LEN + 1);
        assert!(config.validate().is_err());

        assert!(sample_config()
            .with_clip_ttl(MIN_CLIP_TTL - Duration::from_secs(1))
            .is_err());
        assert!(sample_config()
            .with_clip_ttl(MAX_CLIP_TTL + Duration::from_secs(1))
            .is_err());
        assert!(sample_config().with_clip_limits(0, 16).is_err());
        assert!(sample_config().with_clip_limits(MAX_CLIPS + 1, 16).is_err());
        assert!(sample_config()
            .with_clip_limits(1, MAX_CLIP_BYTES + 1)
            .is_err());
        assert!(sample_config().with_clip_limits(2, 2_048).is_ok());
        assert!(sample_config()
            .with_min_wake_interval(MAX_MIN_WAKE_INTERVAL + Duration::from_secs(1))
            .is_err());
    }

    #[test]
    fn owned_prefix_is_the_satellites_own_path() {
        let config = sample_config();
        assert_eq!(
            config.owned_prefix().expect("prefix derives"),
            "/home/rooms/kitchen/voice_satellite"
        );

        let two = VoiceSatelliteConfig::new("/home/voice_satellite", "kitchen", "hey")
            .expect("two segment path is valid");
        assert_eq!(
            two.owned_prefix().expect("prefix derives"),
            "/home/voice_satellite",
            "a satellite must own its own path, never the directory above it"
        );

        let single = VoiceSatelliteConfig::new("/voice_satellite", "kitchen", "hey")
            .expect("single segment path parses");
        assert_eq!(
            single.owned_prefix().expect("prefix derives"),
            "/voice_satellite"
        );

        let root = VoiceSatelliteConfig::new("/", "kitchen", "hey").expect("root parses");
        assert!(root.owned_prefix().is_err());
    }

    #[test]
    fn min_wake_interval_is_bounded() {
        assert_eq!(
            sample_config().min_wake_interval,
            DEFAULT_MIN_WAKE_INTERVAL
        );
        assert!(sample_config()
            .with_min_wake_interval(MAX_MIN_WAKE_INTERVAL + Duration::from_millis(1))
            .is_err());
        assert!(sample_config()
            .with_min_wake_interval(Duration::ZERO)
            .is_ok());
        assert!(sample_config()
            .with_min_wake_interval(Duration::from_secs(1))
            .is_ok());
    }

    #[test]
    fn a_verified_claim_from_a_wake_source_is_downgraded() {
        let verified = SpeakerClaim::verified("/principals/resident_1")
            .expect("the principal path is valid");
        let downgraded = untrusted_speaker_claim(verified.clone());
        assert!(!downgraded.is_verified());
        assert_eq!(downgraded.trust, SpeakerTrust::Unverified);
        assert_eq!(
            downgraded.claimed_principal.as_deref(),
            Some("/principals/resident_1"),
            "the claimed principal is kept as data"
        );
        assert_eq!(downgraded.confidence, verified.confidence);

        let anonymous = SpeakerClaim::unverified();
        assert_eq!(untrusted_speaker_claim(anonymous.clone()), anonymous);
    }

    #[test]
    fn satellite_refuses_an_invalid_configuration() {
        let mut config = sample_config();
        config.max_clips = 0;
        assert!(VoiceSatellite::new(config, Arc::new(ScriptedWakeSource::new())).is_err());
    }

    #[test]
    fn satellite_builds_an_adapter_for_its_own_path() {
        let satellite = VoiceSatellite::new(sample_config(), Arc::new(ScriptedWakeSource::new()))
            .expect("satellite config is valid");
        assert_eq!(satellite.config().room, "kitchen");
        assert_eq!(satellite.clips().max_clips(), DEFAULT_MAX_CLIPS);
        let app = satellite.build().expect("manifest is valid");
        assert_eq!(
            app.manifest().owned_prefix.as_str(),
            "/home/rooms/kitchen/voice_satellite"
        );
        assert_eq!(
            app.manifest().principal_kind,
            PrincipalKind::ExternalUntrusted
        );
        assert!(
            !app.manifest()
                .schemas_emitted
                .contains(&voice_reply()),
            "the satellite never emits voice.reply@1, so it must not declare it"
        );
        assert!(app.manifest().schemas_emitted.contains(&voice_wake()));
    }

    #[tokio::test]
    async fn scripted_source_preserves_insertion_order_and_then_finishes() {
        let mut first = sample_wake();
        first.wake_word = "alpha".to_string();
        let mut second = sample_wake();
        second.wake_word = "bravo".to_string();

        let source =
            ScriptedWakeSource::with_wakes(vec![first, second]).expect("scripted wakes are valid");
        assert_eq!(source.len(), 2);
        assert!(!source.is_empty());

        let (_tx, rx) = watch::channel(false);
        assert_eq!(
            source
                .next_wake(rx.clone())
                .await
                .expect("source never fails")
                .map(|wake| wake.wake_word),
            Some("alpha".to_string())
        );
        assert_eq!(
            source
                .next_wake(rx.clone())
                .await
                .expect("source never fails")
                .map(|wake| wake.wake_word),
            Some("bravo".to_string())
        );
        assert!(source
            .next_wake(rx)
            .await
            .expect("source never fails")
            .is_none());
        assert!(source.is_empty());
    }

    #[test]
    fn scripted_source_enforces_its_cap_and_validates_each_wake() {
        let source = ScriptedWakeSource::new();
        assert!(source.is_empty());

        let mut invalid = sample_wake();
        invalid.audio = Vec::new();
        assert!(source.push(invalid).is_err());

        for _ in 0..ScriptedWakeSource::MAX_QUEUED {
            source.push(sample_wake()).expect("queue has room");
        }
        assert_eq!(source.len(), ScriptedWakeSource::MAX_QUEUED);
        assert!(source.push(sample_wake()).is_err());

        let too_many: Vec<CapturedWake> = (0..ScriptedWakeSource::MAX_QUEUED + 1)
            .map(|_| sample_wake())
            .collect();
        assert!(ScriptedWakeSource::with_wakes(too_many).is_err());
    }

    #[test]
    fn spoken_reply_log_drops_the_oldest_beyond_its_cap() {
        let state = VoiceSatelliteState {
            clips: Arc::new(store(2, 1024)),
            source: Arc::new(ScriptedWakeSource::new()),
            config: sample_config(),
            spoken: Mutex::new(VecDeque::new()),
        };

        for index in 0..MAX_SPOKEN_REPLIES + 4 {
            state.record_reply(VoiceReply {
                wake_id: Uuid::now_v7(),
                satellite_path: "/home/rooms/kitchen/voice_satellite".to_string(),
                text: format!("reply {index}"),
                audio: None,
                voice: None,
                spoken_at: Utc::now(),
            });
        }

        assert_eq!(state.spoken_count(), MAX_SPOKEN_REPLIES);
        let replies = state.spoken_replies();
        assert_eq!(replies.len(), MAX_SPOKEN_REPLIES);
        assert_eq!(
            replies.first().map(|reply| reply.text.as_str()),
            Some("reply 4")
        );
    }
}
