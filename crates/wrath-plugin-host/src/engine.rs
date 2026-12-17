//! The one host engine that runs a plugin.
//!
//! [`EngineCore`] is deterministic: it plans each tick (discovery or polling), takes the
//! replies, runs a command through confirm-after-write, and says what to mount and publish as
//! [`EngineEvent`]s. It never touches a socket: every byte goes through a [`Transport`], and
//! every decision about a protocol through the plugin's [`CodecRunner`].
//!
//! [`PluginAdapter`] is the shell: a `wrath_core::Adapter` that owns the loop, mounts Things,
//! publishes facts and answers requests. A request never waits behind a slow poll: the poll in
//! flight is dropped (its device is read first next tick) and the request is served at once.
//!
//! What the engine guarantees for every plugin, without a line of plugin code:
//!
//! - **Discovery** by broadcast and/or each typed address; new devices mounted, a changed
//!   address followed, a changed profile remounted; paths kept across restarts in the private
//!   store. A found record that asks first is mounted only once its own reply says what it is,
//!   and a mounted one whose reply stops saying so forgets what the earlier reply taught.
//! - **Polling** round-robin, `polls_per_tick` devices a tick; identical requests in one tick
//!   (channels of one device, locks behind one bridge) sent once; a tick ends after two
//!   timeouts and the skipped devices go first next time.
//! - **Retries**: the delay doubles from two ticks. Its cap is eight ticks, raised to at
//!   least a minute for fast polls and limited to 30 minutes for slow polls (one tick minimum).
//!   `availability@1` says `down` after `stale_after` misses and `up` at the next answer.
//! - **Dedup**: a fact is published only when it changed; `color` and `color_temp` are one mode,
//!   so leaving white for the same colour publishes the colour again.
//! - **Confirm-after-write**: the answer to a request is the device's own read-back. Instant
//!   traits must match (within a tolerance); actuating traits must be at the target or moving
//!   toward it, and are then followed until they settle. A stale reply that slipped past the
//!   drain cannot confirm a write: it does not match, so the device is read again.
//! - **Refusals** carry a stable code: `device_unreachable`, `device_timeout`,
//!   `device_refused`, `unsupported_capability`, `protocol_error`, `not_confirmed`.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch};
use wrath_core::{
    ipv4_in_cidrs, Adapter, AdapterContext, AdapterManifest, CoreError, DeliveryClass, Event,
    EventKind, GrantTarget, Origin, Path, PathGlob, ProfileTrait, RouteFilter, SandboxCapability,
    SchemaName, SchemaPattern, Subscription, ThingId,
};

use crate::codec::{
    CodecContext, CodecError, CodecRequest, CodecRunner, Command, Device, FactMap, Found, HttpCall,
};
use crate::kv::{KvBackend, KvStore};
use crate::manifest::{Derived, StreamKind, Transport as PluginTransport, ADAPTER_ERROR_SCHEMA};
use crate::push::PushFrame;
use crate::traits::{is_retained_trait, standard_trait, StandardProfile};
use crate::transport::{Reply, Transport, TransportError, Wire};
use wrath_adapter_sdk::health::{HealthReport, HealthStatus, HealthTracker};
use wrath_adapter_sdk::schemas::{parse_color_str, traits as wrath_traits};
use wrath_traits::{FieldSpec, FieldType, HueDegrees, TraitId, TraitSpec, Unit, UnitFloat};

/// The stable codes a refused request carries.
pub mod codes {
    /// The device could not be reached before sending the write.
    pub const DEVICE_UNREACHABLE: &str = "device_unreachable";
    /// The write timed out after being sent, or the device never reported its state.
    pub const DEVICE_TIMEOUT: &str = "device_timeout";
    /// The device or its cloud said no (an HTTP error, a refusal in the reply).
    pub const DEVICE_REFUSED: &str = "device_refused";
    /// The device's profile has no such trait, or the codec cannot do it.
    pub const UNSUPPORTED_CAPABILITY: &str = "unsupported_capability";
    /// A reply did not follow the protocol.
    pub const PROTOCOL_ERROR: &str = "protocol_error";
    /// Something that moves did not start moving.
    pub const NOT_CONFIRMED: &str = "not_confirmed";
}

/// Read-backs after a write before the engine gives its answer.
pub const CONFIRM_READS: usize = 2;
/// Reads a moving device gets at the front of later ticks until it settles.
pub const SETTLE_READS: u32 = 10;
/// Successful polls an unconfirmed write's causal link waits for before expiring.
const UNCONFIRMED_CAUSE_READS: u32 = 3;
/// Upper bound on the retry delay, rounded down to whole ticks with a minimum of one.
pub const MAX_BACKOFF: Duration = Duration::from_secs(30 * 60);
const MIN_BACKOFF_CAP: Duration = Duration::from_secs(60);
/// How long a broadcast collects replies.
pub const DISCOVERY_WAIT: Duration = Duration::from_millis(2_000);
/// The store key the engine remembers devices under.
pub const DEVICES_KEY: &str = "devices.v1";
/// The most devices one plugin mounts.
pub const MAX_DEVICES: usize = 256;
/// The longest slug.
pub const MAX_SLUG_LEN: usize = 48;
/// Consecutive script/decode failures before the plugin reports degraded health.
pub const CODEC_FAILURE_THRESHOLD: u32 = 2;
const MAX_MESSAGE_CHARS: usize = 120;

/// The hub's time and chance, as a codec sees them.
#[async_trait]
pub trait Clock: Send + Sync {
    /// Wait for a script timer. Replay clocks can advance without a real delay.
    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> i64;
    /// A fresh seed.
    fn random_seed(&self) -> u64;
}

/// The computer's clock and the standard library's per-process random keys.
#[derive(Debug, Default)]
pub struct SystemClock {
    counter: AtomicU64,
}

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or_default()
    }

    fn random_seed(&self) -> u64 {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(self.counter.fetch_add(1, Ordering::Relaxed));
        hasher.finish()
    }
}

/// A clock a test sets by hand: the same run gives the same codec inputs.
#[derive(Debug, Default)]
pub struct ManualClock {
    now_ms: AtomicI64,
    seed: AtomicU64,
}

impl ManualClock {
    /// A clock at `now_ms` whose seeds count up from `seed`.
    pub fn new(now_ms: i64, seed: u64) -> Self {
        Self {
            now_ms: AtomicI64::new(now_ms),
            seed: AtomicU64::new(seed),
        }
    }

    /// Moves the clock forward.
    pub fn advance(&self, ms: i64) {
        self.now_ms.fetch_add(ms, Ordering::Relaxed);
    }
}

#[async_trait]
impl Clock for ManualClock {
    async fn sleep(&self, duration: Duration) {
        self.advance(duration.as_millis() as i64);
        tokio::task::yield_now().await;
    }

    fn now_ms(&self) -> i64 {
        self.now_ms.load(Ordering::Relaxed)
    }

    fn random_seed(&self) -> u64 {
        self.seed.fetch_add(1, Ordering::Relaxed)
    }
}

/// One address a person typed into the setup form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub host: String,
}

impl Target {
    /// A target.
    pub fn new(name: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            host: host.into(),
        }
    }

    /// The items of the form's `targets` group in `settings` (`{"lights": [{"name", "host"}]}`).
    pub fn from_settings(derived: &Derived, settings: &Value) -> Vec<Target> {
        let Some(key) = &derived.discovery.targets else {
            return Vec::new();
        };
        settings
            .get(key)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        let host = item.get("host")?.as_str()?.trim().to_string();
                        let name = item
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|n| !n.is_empty())
                            .unwrap_or(&host)
                            .to_string();
                        Some(Target { name, host })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// What the engine wants mounted, removed or published.
#[derive(Debug, Clone, PartialEq)]
pub enum EngineEvent {
    Mount {
        slug: String,
        profile: String,
        name: String,
    },
    Unmount {
        slug: String,
    },
    Fact {
        slug: String,
        trait_name: String,
        payload: Value,
    },
}

/// The engine's answer to a request.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// Done: the device's own state for the requested trait.
    State(Value),
    /// Not done, and why.
    Refused { code: &'static str, message: String },
}

impl Answer {
    fn refused(code: &'static str, message: impl Into<String>) -> Self {
        let message: String = message.into();
        Self::Refused {
            code,
            message: message.chars().take(MAX_MESSAGE_CHARS).collect(),
        }
    }
}

/// One discovery step.
#[derive(Debug, Clone, PartialEq)]
pub enum DiscoveryJob {
    /// The probe to everyone on the plugin's port.
    Broadcast { payload: Vec<u8> },
    /// The probe to one typed address, or to the cloud.
    Probe { target: Option<Target>, wire: Wire },
    /// The request a found record asked for, before it is added.
    Ask {
        asked: Found,
        target: Option<Target>,
        wire: Wire,
    },
}

/// A host-owned push stream endpoint prepared by the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamTarget {
    pub kind: StreamKind,
    pub url: String,
    pub headers: Vec<(String, String)>,
}

/// One poll: a request and every device whose state it reads.
#[derive(Debug, Clone, PartialEq)]
pub struct PollJob {
    pub wire: Wire,
    pub slugs: Vec<String>,
}

/// What one tick does.
#[derive(Debug, Clone, PartialEq)]
pub enum TickPlan {
    Discovery(Vec<DiscoveryJob>),
    Poll(Vec<PollJob>),
    Idle,
}

/// Why the engine cannot run this plugin.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct EngineError(pub String);

#[derive(Debug, Clone)]
struct Settle {
    trait_name: String,
    target: Value,
    reads_left: u32,
}

/// The key a codec may add to a momentary fact (a `button` press) to name the event it reports.
///
/// A fact that carries it is published once per name and device, however often the codec
/// reports it, and the key is removed before the fact is published. A fact without it is
/// published every time, as before. The names are kept in memory only, so a codec that reads a
/// history must also stop reporting an event once it is no longer recent.
///
/// A reply that holds several events gives the fact as a list of them, oldest first, so that
/// none is lost to a newer one: every event not yet published is published, in that order.
pub const EVENT_KEY: &str = "event";
/// How many event names are remembered per device and trait, and so the most events one reply
/// may report for a trait: of a longer list the newest are taken.
pub const MAX_SEEN_EVENTS: usize = 16;
/// The longest event name; a fact with a longer or empty one is dropped.
pub const MAX_EVENT_ID_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Availability {
    Unknown,
    Up,
    Down { misses: NonZeroU32 },
}

/// An unanswered poll schedules a retry even before the device is considered down.
/// A cloud reply saying "down" clears this delay while the device remains offline.
#[derive(Debug, Clone, Copy)]
struct Retry {
    tick: u64,
    attempts: NonZeroU32,
}

#[derive(Debug, Clone)]
enum PollState {
    Ready,
    Backoff {
        until: Retry,
    },
    Settling {
        settle: Settle,
        next_tick: Option<Retry>,
    },
}

impl PollState {
    fn retry(&self) -> Option<Retry> {
        match self {
            Self::Ready => None,
            Self::Backoff { until } => Some(*until),
            Self::Settling { next_tick, .. } => *next_tick,
        }
    }

    fn due(&self, tick: u64) -> bool {
        self.retry().is_none_or(|retry| retry.tick <= tick)
    }
}

enum CodecHealth {
    Healthy,
    Degraded {
        failures: NonZeroU32,
        reason: String,
    },
}

#[derive(Debug, Clone)]
struct Entry {
    device: Device,
    last: BTreeMap<String, Value>,
    /// The events already published for each momentary trait; see [`EVENT_KEY`].
    seen: BTreeMap<String, VecDeque<String>>,
    availability: Availability,
    poll: PollState,
}

impl Entry {
    fn new(device: Device) -> Self {
        Self {
            device,
            last: BTreeMap::new(),
            seen: BTreeMap::new(),
            availability: Availability::Unknown,
            poll: PollState::Ready,
        }
    }

    fn mark_down(&mut self, misses: NonZeroU32) -> bool {
        let changed = !matches!(self.availability, Availability::Down { .. });
        self.availability = Availability::Down { misses };
        self.poll = PollState::Ready;
        changed
    }

    fn missed(&mut self, retry: Retry, stale_after: u32) -> bool {
        let changed = match self.availability {
            Availability::Down { misses } => self.mark_down(misses.saturating_add(1)),
            _ if retry.attempts.get() >= stale_after => self.mark_down(retry.attempts),
            _ => false,
        };
        if let PollState::Settling { settle, next_tick } = &mut self.poll {
            if settle.reads_left > 1 {
                settle.reads_left -= 1;
                *next_tick = Some(retry);
                return changed;
            }
        }
        self.poll = PollState::Backoff { until: retry };
        changed
    }

    fn reported(&mut self, up: bool) -> bool {
        if !up {
            return self.mark_down(NonZeroU32::MIN);
        }
        let changed = self.availability != Availability::Up;
        self.availability = Availability::Up;
        match &mut self.poll {
            PollState::Settling { next_tick, .. } => *next_tick = None,
            _ => self.poll = PollState::Ready,
        }
        changed
    }
}

/// The deterministic heart of the engine. See the module documentation.
pub struct EngineCore {
    derived: Arc<Derived>,
    codec: Arc<dyn CodecRunner>,
    clock: Arc<dyn Clock>,
    kv: KvStore,
    targets: Vec<Target>,
    devices: BTreeMap<String, Entry>,
    by_id: BTreeMap<String, String>,
    order: Vec<String>,
    cursor: usize,
    front: VecDeque<String>,
    tick: u64,
    next_discovery: u64,
    target_cursor: usize,
    probe: Option<Vec<u8>>,
    asks: VecDeque<(Found, Option<Target>)>,
    next_ask: u64,
    warned_profiles: BTreeSet<String>,
    codec_health: CodecHealth,
}

impl EngineCore {
    /// An engine for `derived` with `codec`, remembering devices in `kv`, probing `targets`.
    pub fn new(
        derived: Arc<Derived>,
        codec: Arc<dyn CodecRunner>,
        clock: Arc<dyn Clock>,
        kv: KvStore,
        targets: Vec<Target>,
    ) -> Result<Self, EngineError> {
        let mut core = Self {
            derived,
            codec,
            clock,
            kv,
            targets: Vec::new(),
            devices: BTreeMap::new(),
            by_id: BTreeMap::new(),
            order: Vec::new(),
            cursor: 0,
            front: VecDeque::new(),
            tick: 0,
            next_discovery: 1,
            target_cursor: 0,
            probe: None,
            asks: VecDeque::new(),
            next_ask: 1,
            warned_profiles: BTreeSet::new(),
            codec_health: CodecHealth::Healthy,
        };
        let ctx = core.ctx();
        core.probe = core
            .codec
            .probe(&ctx)
            .or_else(|| core.derived.discovery.probe.clone().map(String::into_bytes));
        if (matches!(core.derived.transport, PluginTransport::Udp { .. }) || core.derived.is_tcp())
            && core.probe.is_none()
        {
            return Err(EngineError(format!(
                "{} has no way to find devices: give [discovery] probe, or a probe in the codec",
                core.derived.name
            )));
        }
        core.set_targets(targets);
        Ok(core)
    }

    /// Replaces the typed addresses; an address that is not an IPv4 literal inside the
    /// plugin's ranges is left out. The next tick looks for devices again.
    pub fn set_targets(&mut self, targets: Vec<Target>) -> Vec<Target> {
        let (kept, refused): (Vec<Target>, Vec<Target>) = targets.into_iter().partition(|t| {
            t.host
                .parse::<Ipv4Addr>()
                .is_ok_and(|ip| ipv4_in_cidrs(ip, &self.derived.lan_cidrs))
        });
        for target in &refused {
            tracing::warn!(plugin = %self.derived.id, host = %target.host, "an address outside the plugin's local ranges was left out");
        }
        self.targets = kept;
        self.target_cursor = 0;
        self.next_discovery = self.tick + 1;
        refused
    }

    fn ctx(&self) -> CodecContext {
        CodecContext {
            now_ms: self.clock.now_ms(),
            random_seed: self.clock.random_seed(),
        }
    }

    /// The devices mounted now.
    pub fn devices(&self) -> Vec<Device> {
        self.order
            .iter()
            .filter_map(|slug| self.devices.get(slug).map(|e| e.device.clone()))
            .collect()
    }

    /// The private store.
    pub fn kv(&self) -> &KvStore {
        &self.kv
    }

    /// How many consecutive script calls failed or timed out without a success in between.
    pub fn codec_failures(&self) -> u32 {
        match self.codec_health {
            CodecHealth::Healthy => 0,
            CodecHealth::Degraded { failures, .. } => failures.get(),
        }
    }

    /// Plain-language reason while the plugin is degraded due to repeated script failures.
    pub fn codec_degraded_reason(&self) -> Option<&str> {
        match &self.codec_health {
            CodecHealth::Degraded { failures, reason }
                if failures.get() >= CODEC_FAILURE_THRESHOLD =>
            {
                Some(reason)
            }
            _ => None,
        }
    }

    pub(crate) fn is_settling(&self, slug: &str, trait_name: &str) -> bool {
        self.devices.get(slug).is_some_and(|entry| {
            matches!(&entry.poll, PollState::Settling { settle, .. } if settle.trait_name == trait_name)
        })
    }

    pub(crate) fn last_trait_value(&self, slug: &str, trait_name: &str) -> Option<&Value> {
        self.devices
            .get(slug)
            .and_then(|entry| entry.last.get(trait_name))
    }

    pub(crate) fn device_misses(&self, slug: &str) -> u32 {
        self.devices
            .get(slug)
            .map_or(0, |entry| match entry.availability {
                Availability::Down { misses } => misses.get(),
                _ => entry.poll.retry().map_or(0, |retry| retry.attempts.get()),
            })
    }

    pub(crate) fn is_deferred(&self, slug: &str) -> bool {
        self.front.iter().any(|s| s == slug)
    }

    fn record_codec_success(&mut self) {
        let recovered = self.codec_degraded_reason().is_some();
        self.codec_health = CodecHealth::Healthy;
        if recovered {
            tracing::info!(
                plugin = %self.derived.id,
                "The {} plugin is reading device replies again",
                self.derived.name
            );
        }
    }

    fn record_codec_failure(&mut self, err: &CodecError) {
        let failures = match self.codec_health {
            CodecHealth::Healthy => NonZeroU32::MIN,
            CodecHealth::Degraded { failures, .. } => failures.saturating_add(1),
        };
        let detail = plain_codec_detail(err);
        let reason = format!(
            "The {} plugin failed repeatedly: {detail}",
            self.derived.name
        );
        let changed = self.codec_degraded_reason() != Some(reason.as_str());
        self.codec_health = CodecHealth::Degraded { failures, reason };
        if changed && failures.get() >= CODEC_FAILURE_THRESHOLD {
            tracing::warn!(
                plugin = %self.derived.id,
                failures = failures.get(),
                error = %err,
                "The {} plugin failed repeatedly: {detail}",
                self.derived.name
            );
        }
    }

    /// Mounts every device remembered in the store, before any reply.
    pub fn restore(&mut self) -> Vec<EngineEvent> {
        let Some(bytes) = self.kv.get(DEVICES_KEY) else {
            return Vec::new();
        };
        let remembered: Vec<Device> = serde_json::from_slice(bytes).unwrap_or_default();
        let mut events = Vec::new();
        for device in remembered {
            if !self.derived.profiles.contains_key(&device.profile)
                || self.devices.contains_key(&device.slug)
                || self.by_id.contains_key(&device.id)
                || self.devices.len() >= MAX_DEVICES
            {
                continue;
            }
            events.extend(self.mount_events(&device));
            self.by_id.insert(device.id.clone(), device.slug.clone());
            self.order.push(device.slug.clone());
            self.devices.insert(device.slug.clone(), Entry::new(device));
        }
        // Poll restored devices before discovery so state doesn't wait a full interval.
        if self.tick == 0 && !events.is_empty() {
            self.next_discovery = 2;
        }
        events
    }

    fn mount_events(&self, device: &Device) -> Vec<EngineEvent> {
        vec![
            EngineEvent::Mount {
                slug: device.slug.clone(),
                profile: device.profile.clone(),
                name: device.name.clone(),
            },
            EngineEvent::Fact {
                slug: device.slug.clone(),
                trait_name: "name".to_string(),
                payload: json!({ "name": device.name }),
            },
        ]
    }

    fn persist(&mut self) {
        let devices = self.devices();
        let bytes = serde_json::to_vec(&devices).unwrap_or_default();
        if let Err(err) = self.kv.put(DEVICES_KEY, &bytes) {
            tracing::warn!(plugin = %self.derived.id, error = %err, "could not remember the plugin's devices");
        }
    }

    fn slug_for(&self, id: &str) -> String {
        let mut base = String::new();
        for c in id.chars().flat_map(char::to_lowercase) {
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                base.push(c);
            } else if !base.ends_with('-') {
                base.push('-');
            }
        }
        let mut base: String = base.trim_matches('-').chars().take(MAX_SLUG_LEN).collect();
        base = base.trim_end_matches('-').to_string();
        if base.is_empty() || !base.starts_with(|c: char| c.is_ascii_lowercase()) {
            base = format!("d-{base}")
                .trim_end_matches('-')
                .chars()
                .take(MAX_SLUG_LEN)
                .collect();
        }
        // The leaf the plugin's connection health is published at is never a device's.
        let taken = |slug: &str| {
            self.devices.contains_key(slug) || slug == wrath_adapter_sdk::health::HEALTH_THING_LEAF
        };
        if !taken(&base) {
            return base;
        }
        for n in 2.. {
            let suffix = format!("-{n}");
            let stem: String = base.chars().take(MAX_SLUG_LEN - suffix.len()).collect();
            let candidate = format!("{}{suffix}", stem.trim_end_matches('-'));
            if !taken(&candidate) {
                return candidate;
            }
        }
        unreachable!("an unused suffix always exists")
    }

    /// Plans the next tick: discovery when due, otherwise polling.
    pub fn plan_tick(&mut self) -> TickPlan {
        self.tick += 1;
        // Found records are asked between polls: never two ticks running, and the tick after
        // is a poll, so mounted devices keep being read however many records are waiting.
        if self.tick >= self.next_ask {
            let asks = self.take_asks();
            if !asks.is_empty() {
                self.next_ask = self.tick.saturating_add(2);
                self.next_discovery = self.next_discovery.max(self.next_ask);
                return TickPlan::Discovery(asks);
            }
        }
        if self.tick >= self.next_discovery {
            let jobs = self.plan_discovery();
            if !jobs.is_empty() {
                return TickPlan::Discovery(jobs);
            }
        }
        let jobs = self.plan_poll();
        if jobs.is_empty() {
            TickPlan::Idle
        } else {
            TickPlan::Poll(jobs)
        }
    }

    fn discovery_ticks(&self) -> u64 {
        u64::from(
            self.derived
                .discovery
                .every_secs
                .div_ceil(self.derived.poll.every_secs),
        )
        .max(1)
    }

    fn plan_discovery(&mut self) -> Vec<DiscoveryJob> {
        let mut jobs = Vec::new();
        let budget = self.derived.polls_per_tick;
        let mut more_targets = false;
        let derived = Arc::clone(&self.derived);
        if let Some(tcp) = &derived.tcp {
            let probe = self.probe.clone().unwrap_or_default();
            let (batch, more) = self.next_targets(budget);
            more_targets = more;
            for target in batch {
                jobs.push(DiscoveryJob::Probe {
                    wire: Wire::TcpFrame {
                        host: target.host.clone(),
                        port: tcp.port,
                        payload: probe.clone(),
                    },
                    target: Some(target),
                });
            }
        } else {
            match &derived.transport {
                PluginTransport::Udp { port } => {
                    let probe = self.probe.clone().unwrap_or_default();
                    if self.derived.discovery.broadcast {
                        jobs.push(DiscoveryJob::Broadcast {
                            payload: probe.clone(),
                        });
                    }
                    let (batch, more) = self.next_targets(budget);
                    more_targets = more;
                    for target in batch {
                        jobs.push(DiscoveryJob::Probe {
                            wire: Wire::Datagram {
                                host: target.host.clone(),
                                port: *port,
                                payload: probe.clone(),
                            },
                            target: Some(target),
                        });
                    }
                }
                PluginTransport::LanHttp { .. } => {
                    let path = self.derived.discovery.probe.clone().unwrap_or_default();
                    let (batch, more) = self.next_targets(budget);
                    more_targets = more;
                    for target in batch {
                        if let Ok(wire) =
                            self.http_wire(Some(&target.host), &HttpCall::get(path.clone()))
                        {
                            jobs.push(DiscoveryJob::Probe {
                                target: Some(target),
                                wire,
                            });
                        }
                    }
                }
                PluginTransport::CloudHttp { .. } => {
                    let path = self.derived.discovery.probe.clone().unwrap_or_default();
                    let mut call = HttpCall::get(&path);
                    if let Some((base, query)) = path.split_once('?') {
                        call.path = base.to_string();
                        call.query = url::form_urlencoded::parse(query.as_bytes())
                            .into_owned()
                            .collect();
                    }
                    if let Ok(wire) = self.http_wire(None, &call) {
                        jobs.push(DiscoveryJob::Probe { target: None, wire });
                    }
                }
            }
        }
        self.next_discovery = if more_targets {
            self.tick + 1
        } else {
            self.tick + self.discovery_ticks()
        };
        jobs
    }

    /// Keeps a found record until its request is made: it is not a device yet.
    pub fn ask_later(&mut self, asked: Found, target: Option<Target>) {
        let waiting = self.asks.iter().any(|(a, _)| a.id == asked.id);
        if !waiting && self.asks.len() < MAX_DEVICES {
            self.asks.push_back((asked, target));
        }
    }

    /// The requests found records are waiting on, a tick's worth at most.
    pub fn take_asks(&mut self) -> Vec<DiscoveryJob> {
        let mut jobs = Vec::new();
        while jobs.len() < self.derived.polls_per_tick {
            let Some((asked, target)) = self.asks.pop_front() else {
                break;
            };
            let Some(request) = asked.ask.clone() else {
                continue;
            };
            let at = Device {
                id: asked.id.clone(),
                slug: String::new(),
                profile: String::new(),
                host: target.as_ref().map(|t| t.host.clone()),
                name: asked.id.clone(),
                data: Value::Null,
            };
            match self.to_wire(&at, request) {
                Ok(wire) => jobs.push(DiscoveryJob::Ask {
                    asked,
                    target,
                    wire,
                }),
                Err(message) => {
                    tracing::warn!(plugin = %self.derived.id, device = %asked.id, %message, "cannot ask what this device is");
                }
            }
        }
        jobs
    }

    fn next_targets(&mut self, budget: usize) -> (Vec<Target>, bool) {
        let start = self.target_cursor.min(self.targets.len());
        let end = (start + budget).min(self.targets.len());
        let batch = self.targets[start..end].to_vec();
        let more = end < self.targets.len();
        self.target_cursor = if more { end } else { 0 };
        (batch, more)
    }

    fn plan_poll(&mut self) -> Vec<PollJob> {
        let budget = self.derived.polls_per_tick;
        let mut chosen: Vec<String> = Vec::new();
        let mut leftover = VecDeque::new();
        // Settling devices, then those a tick skipped or that sent a non-state reply.
        let settling: Vec<String> = self
            .order
            .iter()
            .filter(|s| {
                self.devices
                    .get(*s)
                    .is_some_and(|e| matches!(e.poll, PollState::Settling { .. }))
            })
            .cloned()
            .collect();
        let deferred: Vec<String> = self.front.drain(..).collect();
        for slug in settling.into_iter().chain(deferred) {
            let Some(entry) = self.devices.get(&slug) else {
                continue;
            };
            if chosen.contains(&slug) {
                continue;
            }
            if entry.poll.due(self.tick) && chosen.len() < budget {
                chosen.push(slug);
            } else if !leftover.contains(&slug) {
                leftover.push_back(slug);
            }
        }
        self.front = leftover;
        let n = self.order.len();
        let mut visited = 0;
        while chosen.len() < budget && visited < n {
            let slug = self.order[self.cursor % n].clone();
            self.cursor = (self.cursor + 1) % n;
            visited += 1;
            let Some(entry) = self.devices.get(&slug) else {
                continue;
            };
            if chosen.contains(&slug) || !entry.poll.due(self.tick) {
                continue;
            }
            chosen.push(slug);
        }
        let mut jobs: Vec<PollJob> = Vec::new();
        for slug in chosen {
            let Some(entry) = self.devices.get(&slug) else {
                continue;
            };
            match self.poll_wire(&entry.device) {
                Ok(Some(wire)) => match jobs.iter_mut().find(|j| j.wire == wire) {
                    Some(job) => job.slugs.push(slug),
                    None => jobs.push(PollJob {
                        wire,
                        slugs: vec![slug],
                    }),
                },
                Ok(None) => {}
                Err(message) => {
                    tracing::warn!(plugin = %self.derived.id, device = %slug, %message, "cannot read this device");
                }
            }
        }
        jobs
    }

    /// Puts the devices of `jobs` first in the next tick: their poll was not finished.
    pub fn defer(&mut self, jobs: &[PollJob]) {
        for job in jobs {
            for slug in &job.slugs {
                if !self.front.contains(slug) {
                    self.front.push_back(slug.clone());
                }
            }
        }
    }

    fn poll_wire(&self, device: &Device) -> Result<Option<Wire>, String> {
        match self.codec.poll_request(device, &self.ctx()) {
            Some(request) => self.to_wire(device, request).map(Some),
            None => {
                if self.derived.is_tcp() {
                    if let Some(text) = &self.derived.poll.request {
                        return self
                            .to_wire(device, CodecRequest::Frame(text.clone().into_bytes()))
                            .map(Some);
                    }
                }
                match (&self.derived.transport, &self.derived.poll.request) {
                    (PluginTransport::Udp { .. }, Some(text)) => self
                        .to_wire(device, CodecRequest::Datagram(text.clone().into_bytes()))
                        .map(Some),
                    (PluginTransport::LanHttp { .. } | PluginTransport::CloudHttp { .. }, None)
                        if self.derived.http.stream.is_some() =>
                    {
                        Ok(None)
                    }
                    _ => Err("the codec gives no poll request".to_string()),
                }
            }
        }
    }

    fn to_wire(&self, device: &Device, request: CodecRequest) -> Result<Wire, String> {
        if let Some(tcp) = &self.derived.tcp {
            return match request {
                CodecRequest::Frame(payload) | CodecRequest::Datagram(payload) => {
                    let host = device
                        .host
                        .clone()
                        .ok_or_else(|| format!("{} has no address yet", device.name))?;
                    Ok(Wire::TcpFrame {
                        host,
                        port: tcp.port,
                        payload,
                    })
                }
                CodecRequest::Http(_) => {
                    Err("a [tcp] plugin's codec asked for an HTTP call".to_string())
                }
            };
        }
        match (&self.derived.transport, request) {
            (PluginTransport::Udp { port }, CodecRequest::Datagram(payload)) => {
                let host = device
                    .host
                    .clone()
                    .ok_or_else(|| format!("{} has no address yet", device.name))?;
                Ok(Wire::Datagram {
                    host,
                    port: *port,
                    payload,
                })
            }
            (PluginTransport::Udp { .. }, CodecRequest::Frame(_) | CodecRequest::Http(_)) => {
                Err("a [udp] plugin's codec asked for a non-datagram request".to_string())
            }
            (_, CodecRequest::Datagram(_) | CodecRequest::Frame(_)) => {
                Err("an [http] plugin's codec asked for a raw frame".to_string())
            }
            (_, CodecRequest::Http(call)) => self.http_wire(device.host.as_deref(), &call),
        }
    }

    fn http_wire(&self, host: Option<&str>, call: &HttpCall) -> Result<Wire, String> {
        if self.derived.is_tcp() {
            return Err("a [tcp] plugin has no HTTP".to_string());
        }
        if !call.path.starts_with('/') || call.path.contains(['?', '#']) {
            return Err(format!("'{}' is not a path", call.path));
        }
        let base = match &self.derived.transport {
            PluginTransport::CloudHttp { base_url, .. } => base_url.clone(),
            PluginTransport::LanHttp { port } => {
                let host = host.ok_or("the device has no address yet")?;
                format!("http://{host}:{port}")
            }
            PluginTransport::Udp { .. } => return Err("a [udp] plugin has no HTTP".to_string()),
        };
        let mut url =
            url::Url::parse(&format!("{base}{}", call.path)).map_err(|e| e.to_string())?;
        let pairs: Vec<(&str, &str)> = call
            .query
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .chain(
                self.derived
                    .http
                    .query
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str())),
            )
            .collect();
        if !pairs.is_empty() {
            url.query_pairs_mut().extend_pairs(pairs);
        }
        let mut headers: Vec<(String, String)> = self
            .derived
            .http
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if call.body.is_some() {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        Ok(Wire::Http {
            method: call.method.as_str().to_string(),
            url: url.to_string(),
            headers,
            body: call.body.clone(),
        })
    }

    /// Builds the URL and headers (including `secret://` placeholders for the host broker)
    /// for this plugin's `[http] stream`, if declared.
    pub fn stream_target(&self, host: Option<&str>) -> Result<Option<StreamTarget>, String> {
        let Some(stream) = &self.derived.http.stream else {
            return Ok(None);
        };
        let wire = self.http_wire(host, &HttpCall::get(stream.path.clone()))?;
        let Wire::Http { url, headers, .. } = wire else {
            return Err("a push stream requires an [http] plugin".to_string());
        };
        Ok(Some(StreamTarget {
            kind: stream.kind,
            url,
            headers,
        }))
    }

    /// Accepts a locally discovered mDNS or SSDP endpoint and returns a ready-to-run probe job.
    ///
    /// Strictly enforces that:
    /// - the plugin declared `[discovery] mdns` or `ssdp_st`,
    /// - `ip` is a strictly local/private IPv4 address inside the plugin's declared `lan_cidrs`
    ///   (rejecting public IPs such as `8.8.8.8`, link-local metadata IPs, and non-IPv4),
    /// - `port` matches the plugin's declared port.
    pub fn on_discovered_endpoint(
        &mut self,
        ip: IpAddr,
        port: u16,
    ) -> Result<DiscoveryJob, EngineError> {
        if self.derived.discovery.mdns.is_none() && self.derived.discovery.ssdp_st.is_none() {
            return Err(EngineError(
                "this plugin declared no [discovery] mdns or ssdp_st".to_string(),
            ));
        }
        if matches!(self.derived.transport, PluginTransport::CloudHttp { .. }) {
            return Err(EngineError(
                "a cloud plugin does not accept local discovered endpoints".to_string(),
            ));
        }
        let IpAddr::V4(v4) = ip else {
            return Err(EngineError(format!(
                "{ip} is not an IPv4 address; local endpoints must use private IPv4"
            )));
        };
        let local = v4.is_private() || v4.is_loopback();
        if !local || !ipv4_in_cidrs(v4, &self.derived.lan_cidrs) {
            return Err(EngineError(format!(
                "{v4} is outside the local ranges this plugin may reach"
            )));
        }
        let declared_port = if let Some(tcp) = &self.derived.tcp {
            tcp.port
        } else {
            match self.derived.transport {
                PluginTransport::Udp { port } | PluginTransport::LanHttp { port } => port,
                PluginTransport::CloudHttp { .. } => unreachable!("checked above"),
            }
        };
        if port == 0 || port != declared_port {
            return Err(EngineError(format!(
                "port {port} does not match the plugin's declared port {declared_port}"
            )));
        }
        let host = v4.to_string();
        let target = Target::new(host.clone(), host.clone());
        if !self.targets.iter().any(|t| t.host == host) && self.targets.len() < MAX_DEVICES {
            self.targets.push(target.clone());
        }
        let wire = if let Some(tcp) = &self.derived.tcp {
            Wire::TcpFrame {
                host,
                port: tcp.port,
                payload: self.probe.clone().unwrap_or_default(),
            }
        } else {
            match &self.derived.transport {
                PluginTransport::Udp { port } => Wire::Datagram {
                    host,
                    port: *port,
                    payload: self.probe.clone().unwrap_or_default(),
                },
                PluginTransport::LanHttp { .. } => {
                    let path = self.derived.discovery.probe.clone().unwrap_or_default();
                    self.http_wire(Some(&host), &HttpCall::get(path))
                        .map_err(EngineError)?
                }
                PluginTransport::CloudHttp { .. } => unreachable!("checked above"),
            }
        };
        Ok(DiscoveryJob::Probe {
            target: Some(target),
            wire,
        })
    }

    /// Handles one pushed frame (SSE event, WebSocket message, or unsolicited TCP frame) from
    /// `host` (`None` for cloud plugins) by calling `codec.decode_event` for each matching device.
    pub fn apply_push_frame(&mut self, host: Option<&str>, frame: &[u8]) -> Vec<EngineEvent> {
        let slugs: Vec<String> = self
            .order
            .iter()
            .filter(|slug| {
                self.devices.get(*slug).is_some_and(|entry| match host {
                    Some(h) => entry.device.host.as_deref() == Some(h),
                    None => true,
                })
            })
            .cloned()
            .collect();
        let mut events = Vec::new();
        for slug in slugs {
            let Some(device) = self.devices.get(&slug).map(|e| e.device.clone()) else {
                continue;
            };
            let ctx = self.ctx();
            match self.codec.decode_event(&device, frame, &ctx) {
                Ok(facts) if facts.is_empty() => {
                    self.record_codec_success();
                }
                Ok(facts) => {
                    self.record_codec_success();
                    events.extend(self.reported(&slug, facts));
                }
                Err(err) => {
                    tracing::debug!(plugin = %self.derived.id, device = %slug, error = %err, "a pushed update was not understood");
                    self.record_codec_failure(&err);
                }
            }
        }
        events
    }

    /// Takes the replies to a broadcast, by sender address.
    pub fn apply_broadcast(
        &mut self,
        result: Result<Vec<(String, Vec<u8>)>, TransportError>,
    ) -> Vec<EngineEvent> {
        let replies = match result {
            Ok(replies) => replies,
            Err(err) => {
                tracing::debug!(plugin = %self.derived.id, error = %err, "a discovery broadcast failed");
                return Vec::new();
            }
        };
        let mut events = Vec::new();
        for (host, bytes) in replies {
            let ctx = self.ctx();
            match self.codec.identify(&bytes, &ctx) {
                Ok(found) => {
                    self.record_codec_success();
                    for item in found {
                        events.extend(self.record_found(item, Some(host.clone()), None));
                    }
                }
                Err(err) => {
                    tracing::debug!(plugin = %self.derived.id, %host, error = %err, "a discovery reply was not understood");
                    self.record_codec_failure(&err);
                }
            }
        }
        events
    }

    /// Takes the reply to one probe.
    pub fn apply_probe(
        &mut self,
        target: Option<&Target>,
        result: Result<Reply, TransportError>,
    ) -> Vec<EngineEvent> {
        let reply = match result {
            Ok(reply) if reply.failed_status().is_none() => reply,
            Ok(reply) => {
                tracing::warn!(plugin = %self.derived.id, status = ?reply.failed_status(), "a discovery request was refused");
                return Vec::new();
            }
            Err(err) => {
                tracing::debug!(plugin = %self.derived.id, error = %err, "a discovery request got no answer");
                return Vec::new();
            }
        };
        let ctx = self.ctx();
        let found = match self.codec.identify(reply.body(), &ctx) {
            Ok(found) => {
                self.record_codec_success();
                found
            }
            Err(err) => {
                let detail = plain_codec_detail(&err);
                tracing::warn!(
                    plugin = %self.derived.id,
                    error = %err,
                    "The {} plugin could not read a discovery reply: {detail}",
                    self.derived.name
                );
                self.record_codec_failure(&err);
                return Vec::new();
            }
        };
        let (asking, found): (Vec<Found>, Vec<Found>) =
            found.into_iter().partition(|item| item.ask.is_some());
        for asked in asking {
            self.ask_later(asked, target.cloned());
        }
        self.record_all(found, target)
    }

    /// Takes the reply to the request a found record asked for.
    pub fn apply_asked(
        &mut self,
        asked: &Found,
        target: Option<&Target>,
        result: Result<Reply, TransportError>,
    ) -> Vec<EngineEvent> {
        let reply = match result {
            Ok(reply) if reply.failed_status().is_none() => reply,
            Ok(reply) => {
                tracing::debug!(plugin = %self.derived.id, device = %asked.id, status = ?reply.failed_status(), "a found device was not added: its own request was refused");
                return Vec::new();
            }
            Err(err) => {
                tracing::debug!(plugin = %self.derived.id, device = %asked.id, error = %err, "a found device was not added: its own request got no answer");
                return Vec::new();
            }
        };
        let ctx = self.ctx();
        match self.codec.identify_asked(asked, reply.body(), &ctx) {
            Ok(mut found) => {
                self.record_codec_success();
                // One question each: an answer cannot ask again.
                found.retain(|item| item.ask.is_none());
                if found.is_empty() {
                    tracing::debug!(plugin = %self.derived.id, device = %asked.id, "a found device was left out: the plugin does not know how to run it");
                }
                if !found.iter().any(|item| item.id.trim() == asked.id.trim()) {
                    self.unlearn(asked.id.trim());
                }
                self.record_all(found, target)
            }
            Err(err) => {
                tracing::warn!(plugin = %self.derived.id, device = %asked.id, error = %err, "a found device was not added: its reply was not understood");
                self.record_codec_failure(&err);
                Vec::new()
            }
        }
    }

    /// The device `id` was asked what it is, and its answer no longer says. What an earlier
    /// answer taught (a gate's own command numbers) may describe a device that has since been
    /// set up differently, so it is dropped, here and in the store: nothing is sent by it
    /// now or after a restart. The device stays mounted and read, and learns again from the
    /// next answer that confirms it. No answer at all is no evidence, and drops nothing.
    fn unlearn(&mut self, id: &str) {
        let known = self
            .by_id
            .get(id)
            .and_then(|slug| self.devices.get_mut(slug));
        let Some(entry) = known.filter(|entry| !entry.device.data.is_null()) else {
            return;
        };
        entry.device.data = Value::Null;
        tracing::warn!(plugin = %self.derived.id, device = %id, "{} no longer describes itself as it did when it was added; it is read but not controlled until it does", entry.device.name);
        self.persist();
    }

    fn record_all(&mut self, found: Vec<Found>, target: Option<&Target>) -> Vec<EngineEvent> {
        // One Thing takes the name typed for its address. Several (the locks behind one
        // bridge, the channels of one relay) keep the names they give themselves, or are
        // numbered after it: "Hall", "Hall 2".
        let several = found.len() > 1;
        let mut events = Vec::new();
        for (index, item) in found.into_iter().enumerate() {
            let name = target.map(|t| match &item.name {
                Some(own) if several && !own.trim().is_empty() => own.trim().to_string(),
                _ if index == 0 => t.name.clone(),
                _ => format!("{} {}", t.name, index + 1),
            });
            events.extend(self.record_found(item, target.map(|t| t.host.clone()), name));
        }
        events
    }

    fn record_found(
        &mut self,
        found: Found,
        host: Option<String>,
        name_hint: Option<String>,
    ) -> Vec<EngineEvent> {
        if !self.derived.profiles.contains_key(&found.profile) {
            if self.warned_profiles.insert(found.profile.clone()) {
                tracing::warn!(plugin = %self.derived.id, profile = %found.profile, "the codec named a profile plugin.toml does not declare; the device was not added");
            }
            return Vec::new();
        }
        let id = found.id.trim().to_string();
        if id.is_empty() || id.len() > 256 {
            return Vec::new();
        }
        let mut events = Vec::new();
        if let Some(slug) = self.by_id.get(&id).cloned() {
            let mut remount = None;
            let mut changed = false;
            if let Some(entry) = self.devices.get_mut(&slug) {
                if host.is_some() && entry.device.host != host {
                    entry.device.host = host;
                    changed = true;
                }
                if !found.data.is_null() && entry.device.data != found.data {
                    entry.device.data = found.data;
                    changed = true;
                }
                if let Some(name) = name_hint.filter(|n| *n != entry.device.name) {
                    entry.device.name = name.clone();
                    events.push(EngineEvent::Fact {
                        slug: slug.clone(),
                        trait_name: "name".to_string(),
                        payload: json!({ "name": name }),
                    });
                    changed = true;
                }
                if entry.device.profile != found.profile {
                    entry.device.profile = found.profile;
                    entry.last.clear();
                    entry.availability = Availability::Unknown;
                    entry.poll = PollState::Ready;
                    remount = Some(entry.device.clone());
                    changed = true;
                }
            }
            if let Some(device) = remount {
                events.push(EngineEvent::Unmount { slug: slug.clone() });
                events.extend(self.mount_events(&device));
            }
            if changed {
                self.persist();
            }
            return events;
        }
        if self.devices.len() >= MAX_DEVICES {
            tracing::warn!(plugin = %self.derived.id, "the plugin already has {MAX_DEVICES} devices; a new one was not added");
            return events;
        }
        let slug = self.slug_for(&id);
        let name = name_hint
            .or_else(|| found.name.clone().filter(|n| !n.trim().is_empty()))
            .unwrap_or_else(|| id.clone());
        let device = Device {
            id: id.clone(),
            slug: slug.clone(),
            profile: found.profile,
            host,
            name,
            data: found.data,
        };
        events.extend(self.mount_events(&device));
        self.by_id.insert(id, slug.clone());
        self.order.push(slug.clone());
        self.devices.insert(slug, Entry::new(device));
        self.persist();
        events
    }

    /// Takes the reply to one poll and hands it to every device that asked.
    pub fn apply_poll(
        &mut self,
        job: &PollJob,
        result: Result<Reply, TransportError>,
    ) -> Vec<EngineEvent> {
        let mut events = Vec::new();
        match result {
            Ok(reply) if reply.failed_status().is_none() => {
                for slug in &job.slugs {
                    let Some(device) = self.devices.get(slug).map(|e| e.device.clone()) else {
                        continue;
                    };
                    let ctx = self.ctx();
                    match self.codec.decode_state(&device, reply.body(), &ctx) {
                        Ok(facts) if facts.is_empty() => {
                            self.record_codec_success();
                            // Not a state reply (a late acknowledgement): read again first.
                            if !self.front.contains(slug) {
                                self.front.push_back(slug.clone());
                            }
                        }
                        Ok(facts) => {
                            self.record_codec_success();
                            events.extend(self.reported(slug, facts));
                        }
                        Err(err) => {
                            tracing::debug!(plugin = %self.derived.id, device = %slug, error = %err, "a state reply was not understood");
                            self.record_codec_failure(&err);
                            events.extend(self.missed(slug));
                        }
                    }
                }
            }
            Ok(reply) => {
                tracing::debug!(plugin = %self.derived.id, status = ?reply.failed_status(), "a poll was refused");
                for slug in &job.slugs {
                    events.extend(self.missed(slug));
                }
            }
            Err(err) => {
                tracing::debug!(plugin = %self.derived.id, error = %err, "a poll got no answer");
                for slug in &job.slugs {
                    events.extend(self.missed(slug));
                }
            }
        }
        events
    }

    fn max_backoff_ticks(&self) -> u64 {
        let interval = u64::from(self.derived.poll.every_secs);
        let minute = MIN_BACKOFF_CAP.as_secs().div_ceil(interval);
        let longest = (MAX_BACKOFF.as_secs() / interval).max(1);
        8_u64.clamp(minute, longest)
    }

    fn missed(&mut self, slug: &str) -> Vec<EngineEvent> {
        let tick = self.tick;
        let cap = self.max_backoff_ticks();
        let stale_after = self.derived.poll.stale_after;
        let Some(entry) = self.devices.get_mut(slug) else {
            return Vec::new();
        };
        let attempts = entry
            .poll
            .retry()
            .map_or(NonZeroU32::MIN, |retry| retry.attempts.saturating_add(1));
        let backoff = 1u64.checked_shl(attempts.get()).unwrap_or(cap).min(cap);
        if attempts.get() >= 2 {
            tracing::warn!(
                plugin = %self.derived.id,
                device = %slug,
                misses = attempts.get(),
                retry_ticks = backoff,
                "Device poll failed repeatedly"
            );
        }
        let retry = Retry {
            tick: tick.saturating_add(backoff),
            attempts,
        };
        if entry.missed(retry, stale_after) {
            return vec![EngineEvent::Fact {
                slug: slug.to_string(),
                trait_name: "availability".to_string(),
                payload: json!({ "status": "down" }),
            }];
        }
        Vec::new()
    }

    /// A device answered with `facts`: it is up, and what changed is published.
    fn reported(&mut self, slug: &str, mut facts: FactMap) -> Vec<EngineEvent> {
        let Some(profile) = self
            .devices
            .get(slug)
            .and_then(|e| self.derived.profiles.get(&e.device.profile))
            .cloned()
        else {
            return Vec::new();
        };
        let Some(entry) = self.devices.get_mut(slug) else {
            return Vec::new();
        };
        let mut events = Vec::new();
        // A cloud may know a device is offline although the cloud itself answered.
        let up = match facts.remove("availability") {
            Some(payload) => payload.get("status").and_then(Value::as_str) != Some("down"),
            None => true,
        };
        if entry.reported(up) {
            events.push(EngineEvent::Fact {
                slug: slug.to_string(),
                trait_name: "availability".to_string(),
                payload: json!({ "status": if up { "up" } else { "down" } }),
            });
        }
        facts.remove("name");
        let present: BTreeSet<String> = facts.keys().cloned().collect();
        for (trait_name, payload) in facts {
            if !profile.has(&trait_name) {
                continue;
            }
            if !is_retained_trait(&trait_name) {
                // One reply can hold several events (two presses since the last read): a list,
                // oldest first, each published in turn. Only as many as are remembered are
                // taken, the newest, so none is forgotten while it is still being reported.
                let reported = match payload {
                    Value::Array(several) => several,
                    one => vec![one],
                };
                let older = reported.len().saturating_sub(MAX_SEEN_EVENTS);
                for mut payload in reported.into_iter().skip(older) {
                    // A service that is polled reports the same press in every reply until it
                    // ages out. The codec names the press, and a press already published is
                    // not published again. The name never leaves the host.
                    if let Some(event) = payload.as_object_mut().and_then(|o| o.remove(EVENT_KEY)) {
                        let Some(event) = event
                            .as_str()
                            .filter(|id| !id.is_empty() && id.len() <= MAX_EVENT_ID_BYTES)
                        else {
                            continue;
                        };
                        let seen = entry.seen.entry(trait_name.clone()).or_default();
                        if seen.iter().any(|known| known == event) {
                            continue;
                        }
                        if seen.len() >= MAX_SEEN_EVENTS {
                            seen.pop_front();
                        }
                        seen.push_back(event.to_owned());
                    }
                    events.push(EngineEvent::Fact {
                        slug: slug.to_string(),
                        trait_name: trait_name.clone(),
                        payload,
                    });
                }
                continue;
            }
            if entry.last.get(&trait_name) == Some(&payload) {
                continue;
            }
            // A light shows a colour or a white: the two are one mode, so publishing one makes
            // the other publishable again, even unchanged.
            let partner = match trait_name.as_str() {
                "color" => Some("color_temp"),
                "color_temp" => Some("color"),
                _ => None,
            };
            if let Some(partner) = partner.filter(|p| !present.contains(*p)) {
                entry.last.remove(partner);
            }
            entry.last.insert(trait_name.clone(), payload.clone());
            events.push(EngineEvent::Fact {
                slug: slug.to_string(),
                trait_name,
                payload,
            });
        }
        if let PollState::Settling { settle, .. } = &mut entry.poll {
            let done = entry.last.get(&settle.trait_name).is_some_and(|r| {
                progress(&settle.trait_name, &settle.target, r, None) == Progress::AtTarget
            });
            if done || settle.reads_left <= 1 {
                entry.poll = PollState::Ready;
            } else {
                settle.reads_left -= 1;
            }
        }
        events
    }

    /// Runs one request through the codec, the device and confirm-after-write.
    pub async fn command(
        &mut self,
        transport: &dyn Transport,
        slug: &str,
        schema: &SchemaName,
        payload: &Value,
    ) -> (Vec<EngineEvent>, Answer) {
        let plugin = self.derived.name.clone();
        let Some(device) = self.devices.get(slug).map(|e| e.device.clone()) else {
            return (
                Vec::new(),
                Answer::refused(
                    codes::DEVICE_UNREACHABLE,
                    format!("{plugin} has no device here"),
                ),
            );
        };
        let name = device.name.clone();
        let trait_name = schema.family().to_string();
        let accepts = self
            .derived
            .profiles
            .get(&device.profile)
            .is_some_and(|p| p.accepts().contains(schema));
        if !accepts {
            return (
                Vec::new(),
                Answer::refused(
                    codes::UNSUPPORTED_CAPABILITY,
                    format!("{name} cannot take {}", schema.as_str()),
                ),
            );
        }
        let mut command = normalise_command(&self.derived, &trait_name, payload);
        command.current = self.last_trait_value(slug, &trait_name).cloned();
        let ctx = self.ctx();
        let request = match self.codec.encode_command(&device, &command, &ctx) {
            Ok(request) => {
                self.record_codec_success();
                request
            }
            Err(CodecError::Unsupported) => {
                return (
                    Vec::new(),
                    Answer::refused(
                        codes::UNSUPPORTED_CAPABILITY,
                        format!("{name} cannot do that"),
                    ),
                );
            }
            Err(CodecError::Malformed(m)) => {
                self.record_codec_failure(&CodecError::Malformed(m.clone()));
                return (Vec::new(), Answer::refused(codes::PROTOCOL_ERROR, m));
            }
            Err(CodecError::Refused(m)) => {
                return (Vec::new(), Answer::refused(codes::DEVICE_REFUSED, m));
            }
        };
        let wire = match self.to_wire(&device, request) {
            Ok(wire) => wire,
            Err(message) => {
                return (
                    Vec::new(),
                    Answer::refused(codes::DEVICE_UNREACHABLE, message),
                );
            }
        };
        let timeout = self.derived.request_timeout;
        // Commands are absolute, so one resend is safe.
        let mut sent = transport.exchange(&wire, timeout).await;
        let mut timed_out = matches!(sent, Err(TransportError::Timeout));
        if matches!(
            sent,
            Err(TransportError::Timeout | TransportError::Unreachable(_))
        ) {
            sent = transport.exchange(&wire, timeout).await;
            timed_out |= matches!(sent, Err(TransportError::Timeout));
        }
        match sent {
            Err(TransportError::Denied(message)) => {
                return (
                    Vec::new(),
                    Answer::refused(codes::DEVICE_UNREACHABLE, message),
                );
            }
            Err(TransportError::Timeout) => {
                return (
                    Vec::new(),
                    Answer::refused(
                        codes::DEVICE_TIMEOUT,
                        format!("{name} did not answer in time"),
                    ),
                );
            }
            Err(TransportError::Unreachable(_)) if timed_out => {
                return (
                    Vec::new(),
                    Answer::refused(
                        codes::DEVICE_TIMEOUT,
                        format!("{name} did not answer in time"),
                    ),
                );
            }
            Err(TransportError::Unreachable(_)) => {
                return (
                    Vec::new(),
                    Answer::refused(codes::DEVICE_UNREACHABLE, format!("{name} did not answer")),
                );
            }
            Ok(reply) => {
                if let Some(status) = reply.failed_status() {
                    let message = if status == 401 {
                        format!("{name} asks for a password; add it in the integration's settings")
                    } else {
                        format!("{name} answered HTTP {status}")
                    };
                    return (Vec::new(), Answer::refused(codes::DEVICE_REFUSED, message));
                }
            }
        }

        if !self.derived.poll.confirm {
            // Eventual state: the next poll corrects it. Never an actuating trait.
            return (Vec::new(), Answer::State(command.payload));
        }
        self.confirm(transport, slug, &device, &command).await
    }

    async fn confirm(
        &mut self,
        transport: &dyn Transport,
        slug: &str,
        device: &Device,
        command: &Command,
    ) -> (Vec<EngineEvent>, Answer) {
        let name = device.name.clone();
        let trait_name = command.trait_name.clone();
        let actuates = standard_trait(&trait_name).is_some_and(|s| s.actuates());
        let mut events = Vec::new();
        let mut last_reported: Option<Value> = None;
        let timeout = self.derived.request_timeout;
        for _ in 0..CONFIRM_READS {
            let wire = match self.poll_wire(device) {
                Ok(Some(wire)) => wire,
                Ok(None) | Err(_) => break,
            };
            let reply = match transport.exchange(&wire, timeout).await {
                Ok(reply) if reply.failed_status().is_none() => reply,
                _ => continue,
            };
            let ctx = self.ctx();
            let facts = match self.codec.decode_state(device, reply.body(), &ctx) {
                Ok(facts) => {
                    self.record_codec_success();
                    facts
                }
                Err(err) => {
                    self.record_codec_failure(&err);
                    return (
                        events,
                        Answer::refused(codes::PROTOCOL_ERROR, err.to_string()),
                    );
                }
            };
            if facts.is_empty() {
                continue;
            }
            let previous = self
                .devices
                .get(slug)
                .and_then(|e| e.last.get(&trait_name).cloned());
            let reported = facts.get(&trait_name).cloned();
            events.extend(self.reported(slug, facts));
            let Some(reported) = reported else {
                continue;
            };
            last_reported = Some(reported.clone());
            match progress(&trait_name, &command.payload, &reported, previous.as_ref()) {
                Progress::AtTarget => return (events, Answer::State(reported)),
                Progress::Moving => {
                    if let Some(entry) = self
                        .devices
                        .get_mut(slug)
                        .filter(|e| e.availability == Availability::Up)
                    {
                        entry.poll = PollState::Settling {
                            settle: Settle {
                                trait_name: trait_name.clone(),
                                target: command.payload.clone(),
                                reads_left: SETTLE_READS,
                            },
                            next_tick: None,
                        };
                    }
                    return (events, Answer::State(reported));
                }
                Progress::NotMoving => {}
            }
        }
        let answer = match last_reported {
            None => Answer::refused(
                codes::DEVICE_TIMEOUT,
                format!("{name} did not report its state"),
            ),
            Some(_) if actuates => {
                Answer::refused(codes::NOT_CONFIRMED, format!("{name} did not start moving"))
            }
            // The device's own answer is the truth, even when it differs (a 10% floor).
            Some(reported) => Answer::State(reported),
        };
        (events, answer)
    }
}

fn plain_codec_detail(err: &CodecError) -> String {
    match err {
        CodecError::Unsupported => "does not support that action".to_string(),
        CodecError::Refused(msg) => plain_reason_text(msg, "the device refused the request"),
        CodecError::Malformed(msg) => plain_reason_text(msg, "could not read device replies"),
    }
}

fn plain_reason_text(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find("took longer than") {
        let rest = trimmed[idx..].trim();
        if !rest.is_empty() && !has_internal_jargon(rest) {
            return rest.to_string();
        }
        return "took too long to finish".to_string();
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        return "took too long to finish".to_string();
    }
    if let Some(idx) = lower.find("used more than") {
        let rest = trimmed[idx..].trim();
        if !rest.is_empty() && !has_internal_jargon(rest) {
            return rest.to_string();
        }
        return "used too much memory".to_string();
    }
    if let Some(idx) = lower.find("larger than") {
        let rest = trimmed[idx..].trim();
        if !rest.is_empty() && !has_internal_jargon(rest) {
            return format!("answer was {rest}");
        }
        return "answer was too large".to_string();
    }
    if lower.contains("was stopped") {
        return "was stopped".to_string();
    }
    if trimmed.is_empty() || has_internal_jargon(trimmed) {
        return fallback.to_string();
    }
    trimmed.chars().take(MAX_MESSAGE_CHARS).collect()
}

fn has_internal_jargon(text: &str) -> bool {
    const SHAPES: &[&str] = &[
        "secret://",
        "secret handle",
        "vault handle",
        "some(",
        "{",
        "}",
        "::",
        "deserializ",
        "@1",
    ];
    const WORDS: &[&str] = &[
        "adapter",
        "adapters",
        "manifest",
        "exfiltration",
        "egress",
        "principal",
        "principals",
        "grant",
        "grants",
        "schema",
        "schemas",
        "bus",
        "eventbus",
        "owned_prefix",
        "sandbox",
        "capability",
        "capabilities",
        "thing",
        "things",
        "flow",
        "flows",
        "diagnostic",
        "handle",
        "codec",
        "reducer",
        "fact",
        "facts",
        "cidr",
        "cidrs",
        "transport",
        "payload",
        "payloads",
        "emit",
        "emits",
        "emitted",
        "emission",
        "mount",
        "mounted",
        "mounting",
        "interpreter",
        "httpspec",
        "serde",
        "kernel",
        "supervisor",
        "daemon",
        "localonly",
        "unwrap",
        "panicked",
        "path",
        "paths",
        "glob",
        "invariant",
        "timeout",
        "timed",
    ];
    let lower = text.to_ascii_lowercase();
    SHAPES.iter().any(|shape| lower.contains(shape))
        || lower
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| WORDS.contains(&word))
}

/// Commands use canonical writable names. Keep device-specific extensions intact.
fn normalise_fields(
    spec: &TraitSpec,
    object: &mut serde_json::Map<String, Value>,
    derived: &Derived,
) {
    for field in spec.fields.iter().filter(|f| f.writable) {
        for &alias in field.aliases {
            // Some compatibility spellings are fields in their own right. Keep
            // both when supplied so a codec can reject conflicting valve writes.
            if spec.field(alias).is_some() && object.contains_key(field.canonical) {
                continue;
            }
            if let Some(value) = object.remove(alias) {
                object.entry(field.canonical).or_insert(value);
            }
        }
        let (Some(bounds), Some(value)) = (field.bounds(), object.get_mut(field.canonical)) else {
            continue;
        };
        let Some(n) = value.as_f64() else { continue };
        if field.step() == Some(1.) {
            // Preserve integer wire types. A fractional channel is invalid.
            if n.fract() == 0. {
                *value = json!(bounds.clamp(n) as i64);
            }
        } else if bounds == UnitFloat::BOUNDS {
            let level = UnitFloat::clamped(n);
            // WiZ reserves zero for off and dims in whole percentages.
            *value = if derived.id == "wiz" && spec.id == TraitId::Brightness && level.as_f64() > 0.
            {
                json!(UnitFloat::from_percent(
                    level.to_percent_u8().max(10).into()
                ))
            } else {
                json!(level)
            };
        } else {
            *value = json!(bounds.clamp(n));
        }
    }
}

/// A request as the codec sees it: kelvin from mireds and clamped to `[ranges] kelvin`, levels
/// and positions clamped to 0..1. The engine and `tests/replies.toml` both use it.
pub fn normalise_command(derived: &Derived, trait_name: &str, payload: &Value) -> Command {
    let mut payload = payload.clone();
    if let (Some(spec), Some(object)) = (wrath_traits::lookup(trait_name), payload.as_object_mut())
    {
        match spec.id {
            TraitId::ColorTemp => {
                let kelvin = object.get("kelvin").and_then(Value::as_f64).or_else(|| {
                    object
                        .get("mireds")
                        .and_then(Value::as_f64)
                        .filter(|m| *m > 0.0)
                        .map(|m| 1_000_000.0 / m)
                });
                if let Some(kelvin) = kelvin {
                    let (low, high) = derived.kelvin;
                    let clamped = kelvin.round().clamp(f64::from(low), f64::from(high)) as u32;
                    object.insert("kelvin".to_string(), json!(clamped));
                    object.remove("mireds");
                }
            }
            TraitId::Color => {
                // Keep the actual channels, including intensity, for RGB read-back.
                if let Some(rgb) = object
                    .get("hex")
                    .and_then(Value::as_str)
                    .and_then(|raw| parse_color_str(raw).ok())
                {
                    object.remove("hex");
                    object.insert("r".into(), rgb.r.into());
                    object.insert("g".into(), rgb.g.into());
                    object.insert("b".into(), rgb.b.into());
                }
            }
            _ => {}
        }
        normalise_fields(spec, object, derived);
    }
    Command {
        current: None,
        trait_name: trait_name.to_string(),
        payload,
    }
}

fn tolerance(field: &FieldSpec) -> f64 {
    let FieldType::Number { unit, bounds, .. } = field.ty else {
        return 0.;
    };
    match unit {
        Unit::Kelvin => 50.,
        // A thermostat may round to the nearest half degree.
        Unit::Celsius if field.writable => 0.25,
        Unit::Celsius => 2.,
        Unit::Percent => 0.02 * wrath_traits::Percent::BOUNDS.max,
        _ if bounds == Some(HueDegrees::BOUNDS) => 2.,
        _ if bounds == Some(UnitFloat::BOUNDS) && field.canonical == "volume" => 0.01,
        _ if bounds == Some(UnitFloat::BOUNDS) => 0.02,
        _ if field.canonical == "mireds" => 5.,
        _ if field.step().is_some() => 0.,
        _ => 0.02,
    }
}

/// Whether every key shared by both payloads agrees and at least one is shared.
pub fn matches_request(requested: &Value, reported: &Value) -> bool {
    matches_fields(None, requested, reported)
}

fn matches_fields(spec: Option<&TraitSpec>, requested: &Value, reported: &Value) -> bool {
    let (Some(req), Some(rep)) = (requested.as_object(), reported.as_object()) else {
        return requested == reported;
    };
    let mut compared = false;
    for (key, want) in req {
        let field = match spec {
            Some(s) => s
                .fields
                .iter()
                .find(|f| f.canonical == key || f.aliases.contains(&key.as_str())),
            None => wrath_traits::ALL_TRAITS.iter().find_map(|s| s.field(key)),
        };
        let got = match (spec, field) {
            (Some(_), Some(f)) => f.read(reported, Some).map(|(_, v)| v),
            _ => rep.get(key),
        };
        let Some(got) = got else {
            if field.is_some_and(|f| f.writable)
                && spec.is_some_and(|s| matches!(s.id, TraitId::Thermostat | TraitId::Fan))
            {
                return false;
            }
            continue;
        };
        compared = true;
        let same = match (want.as_f64(), got.as_f64()) {
            (Some(w), Some(g)) => (w - g).abs() <= field.map_or(0.02, tolerance),
            _ => want == got,
        };
        if !same {
            return false;
        }
    }
    compared
}

/// Where something that moves is, relative to what was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    AtTarget,
    Moving,
    NotMoving,
}

/// Only an observed axis can confirm motion. A reported target can be an
/// immediate echo, even while the blind is stationary.
fn cover_progress(
    spec: &TraitSpec,
    requested: &Value,
    reported: &Value,
    previous: Option<&Value>,
) -> Progress {
    let action = requested["action"].as_str();
    let state = reported["state"].as_str();
    if action == Some("stop") {
        return if matches!(state, Some("stopped" | "open" | "closed")) {
            Progress::AtTarget
        } else {
            Progress::NotMoving
        };
    }
    let mut result = None;
    for field in spec
        .fields
        .iter()
        .filter(|f| f.writable && f.bounds() == Some(UnitFloat::BOUNDS))
    {
        let axis = field
            .canonical
            .strip_prefix("target_")
            .unwrap_or(field.canonical);
        let target = field
            .read_f64(requested)
            .or(match (field.canonical, action) {
                ("position", Some("open")) => Some(UnitFloat::BOUNDS.max),
                ("position", Some("close")) => Some(UnitFloat::BOUNDS.min),
                _ => None,
            });
        let Some(target) = target else { continue };
        let current = spec.read_f64(reported, axis);
        let before = previous.and_then(|p| spec.read_f64(p, axis));
        let close = |n: f64| (n - target).abs() <= tolerance(field);
        // Only the lift axis has named end stops and travel directions.
        let direction = if axis == "position" { state } else { None };
        let progress = match (action, direction) {
            (Some("open"), Some("opening")) | (Some("close"), Some("closing")) => Progress::Moving,
            (Some("open"), Some("closing")) | (Some("close"), Some("opening")) => {
                return Progress::NotMoving
            }
            _ if current.is_some_and(close)
                || direction == Some("open") && close(UnitFloat::BOUNDS.max)
                || direction == Some("closed") && close(UnitFloat::BOUNDS.min) =>
            {
                Progress::AtTarget
            }
            (_, Some("opening")) if current.or(before).is_none_or(|n| target > n) => {
                Progress::Moving
            }
            (_, Some("closing")) if current.or(before).is_none_or(|n| target < n) => {
                Progress::Moving
            }
            _ if current
                .zip(before)
                .is_some_and(|(n, old)| (target - n).abs() + 0.005 < (target - old).abs()) =>
            {
                Progress::Moving
            }
            _ => return Progress::NotMoving,
        };
        if result != Some(Progress::Moving) {
            result = Some(progress);
        }
    }
    result.unwrap_or(Progress::NotMoving)
}

/// Whether an actuating trait is at the target, moving toward it, or neither.
pub fn progress(
    trait_name: &str,
    requested: &Value,
    reported: &Value,
    previous: Option<&Value>,
) -> Progress {
    let spec = wrath_traits::lookup(trait_name);
    match spec.map(|s| s.id) {
        Some(TraitId::MediaPlayer) if requested.get("action").is_some() => {
            let confirmed = match requested["action"].as_str() {
                Some("play") => reported["state"] == "playing",
                Some("pause") => reported["state"] == "paused",
                Some("stop") => {
                    matches!(reported["state"].as_str(), Some("idle" | "off" | "paused"))
                }
                Some("next" | "previous") => {
                    previous.is_some_and(|v| v["title"] != reported["title"])
                }
                Some("mute") => reported["muted"] == true,
                Some("unmute") => reported["muted"] == false,
                Some("set_volume") => {
                    let volume = wrath_traits::MEDIA_PLAYER
                        .field("volume")
                        .expect("catalog volume");
                    volume
                        .read_f64(requested)
                        .zip(volume.read_f64(reported))
                        .is_some_and(|(a, b)| (a - b).abs() <= tolerance(volume))
                }
                Some("select_source") => {
                    requested["source"].is_string() && requested["source"] == reported["source"]
                }
                _ => false,
            };
            if confirmed {
                Progress::AtTarget
            } else {
                Progress::NotMoving
            }
        }
        Some(id @ (TraitId::Cover | TraitId::Blind)) => {
            cover_progress(id.spec(), requested, reported, previous)
        }
        Some(TraitId::Lock) => {
            let Some(want) = requested.get("locked").and_then(Value::as_bool) else {
                return Progress::NotMoving;
            };
            if reported.get("locked").and_then(Value::as_bool) == Some(want) {
                return Progress::AtTarget;
            }
            match reported["state"].as_str() {
                Some("locking") if want => Progress::Moving,
                Some("unlocking") if !want => Progress::Moving,
                _ => Progress::NotMoving,
            }
        }
        Some(TraitId::Valve) => {
            let read = |v| wrath_traits::VALVE.read_bool(v, "active");
            if read(requested).is_some_and(|want| read(reported) == Some(want)) {
                Progress::AtTarget
            } else {
                Progress::NotMoving
            }
        }
        Some(TraitId::SecuritySystem) => {
            let Some(want) = requested["target_state"]
                .as_str()
                .or_else(|| requested["state"].as_str())
            else {
                return Progress::NotMoving;
            };
            if reported["state"].as_str() == Some(want) {
                return Progress::AtTarget;
            }
            let shows_arming = ["mode", "state"]
                .iter()
                .any(|key| matches!(reported[key].as_str(), Some("arming" | "pending")));
            if want != "disarmed" && shows_arming {
                Progress::Moving
            } else {
                Progress::NotMoving
            }
        }
        _ => {
            if matches_fields(spec, requested, reported) {
                Progress::AtTarget
            } else {
                Progress::NotMoving
            }
        }
    }
}

enum Ticks {
    Every(Duration),
    Manual(tokio::sync::Mutex<mpsc::Receiver<oneshot::Sender<()>>>),
}

/// Starts ticks by hand, for a test or a "refresh now" button.
#[derive(Clone)]
pub struct TickHandle(mpsc::Sender<oneshot::Sender<()>>);

impl TickHandle {
    /// Starts one tick; the receiver resolves when it has finished.
    pub fn start(&self) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        let _ = self.0.try_send(tx);
        rx
    }

    /// Runs one tick and waits for it to finish.
    pub async fn tick(&self) {
        let _ = self.start().await;
    }
}

type DiscoveryInjection = (IpAddr, u16, oneshot::Sender<Result<(), EngineError>>);

/// Feeds locally discovered mDNS or SSDP endpoints into a running [`PluginAdapter`].
#[derive(Clone)]
pub struct DiscoveryHandle(mpsc::Sender<DiscoveryInjection>);

impl DiscoveryHandle {
    /// Injects a discovered `(ip, port)` endpoint. Resolves with `Ok(())` once accepted and
    /// probed, or `Err(EngineError)` if rejected (for example a public IP like `8.8.8.8`).
    pub async fn on_discovered_endpoint(&self, ip: IpAddr, port: u16) -> Result<(), EngineError> {
        let (tx, rx) = oneshot::channel();
        self.0
            .send((ip, port, tx))
            .await
            .map_err(|_| EngineError("the plugin is not running".to_string()))?;
        rx.await
            .map_err(|_| EngineError("the plugin stopped before answering".to_string()))?
    }
}

#[derive(Clone)]
enum PendingCauseKind {
    /// An unconfirmed write (`confirm = false`, or a dispatched write that timed out before
    /// confirming) waiting for a subsequent poll or push observation to report the new state.
    Unconfirmed {
        target: Value,
        observations_left: u32,
    },
    /// A confirmed moving actuating trait being followed until `EngineCore` finishes settling.
    Settling,
}

#[derive(Clone)]
struct PendingCause {
    request: Event,
    seq: u64,
    kind: PendingCauseKind,
}

/// Tracks originating `Request` events whose resulting `Fact`s arrive on a later poll or push
/// frame (such as `confirm = false` plugins and settling actuating traits), so provenance and
/// causality propagate via `Event::derived_from` instead of being laundered into fresh facts.
#[derive(Default)]
struct PendingCauses {
    next_seq: u64,
    by_trait: HashMap<(String, String), PendingCause>,
}

impl PendingCauses {
    #[allow(clippy::too_many_arguments)]
    fn record_after_command(
        &mut self,
        core: &EngineCore,
        confirm: bool,
        slug: &str,
        trait_name: &str,
        target: Value,
        answer: &Answer,
        request: &Event,
    ) {
        let key = (slug.to_string(), trait_name.to_string());
        if core.is_settling(slug, trait_name) {
            self.next_seq = self.next_seq.wrapping_add(1);
            self.by_trait.insert(
                key,
                PendingCause {
                    request: request.clone(),
                    seq: self.next_seq,
                    kind: PendingCauseKind::Settling,
                },
            );
            return;
        }
        match answer {
            Answer::State(reported) if !confirm => {
                self.next_seq = self.next_seq.wrapping_add(1);
                self.by_trait.insert(
                    key,
                    PendingCause {
                        request: request.clone(),
                        seq: self.next_seq,
                        kind: PendingCauseKind::Unconfirmed {
                            target: reported.clone(),
                            observations_left: UNCONFIRMED_CAUSE_READS,
                        },
                    },
                );
            }
            Answer::State(reported)
                if progress(trait_name, &target, reported, None) != Progress::AtTarget =>
            {
                self.next_seq = self.next_seq.wrapping_add(1);
                self.by_trait.insert(
                    key,
                    PendingCause {
                        request: request.clone(),
                        seq: self.next_seq,
                        kind: PendingCauseKind::Unconfirmed {
                            target,
                            observations_left: UNCONFIRMED_CAUSE_READS,
                        },
                    },
                );
            }
            Answer::State(_) => {
                self.by_trait.remove(&key);
            }
            Answer::Refused {
                code: codes::DEVICE_TIMEOUT | codes::NOT_CONFIRMED,
                ..
            } => {
                self.next_seq = self.next_seq.wrapping_add(1);
                self.by_trait.insert(
                    key,
                    PendingCause {
                        request: request.clone(),
                        seq: self.next_seq,
                        kind: PendingCauseKind::Unconfirmed {
                            target,
                            observations_left: UNCONFIRMED_CAUSE_READS,
                        },
                    },
                );
            }
            Answer::Refused { .. } => {}
        }
    }

    fn cause_for(&self, slug: &str, trait_name: &str) -> Option<&Event> {
        if matches!(trait_name, "availability" | "name") {
            return None;
        }
        if let Some(entry) = self
            .by_trait
            .get(&(slug.to_string(), trait_name.to_string()))
        {
            return Some(&entry.request);
        }
        // Side-effect traits observed in the same device state update (for example, setting
        // brightness on an off light also turns switch on) inherit the pending cause on that
        // device, preferring LLM-derived and externally tainted causes.
        self.by_trait
            .iter()
            .filter(|((s, _), _)| s == slug)
            .map(|(_, entry)| entry)
            .max_by_key(|entry| {
                let p = &entry.request.provenance();
                (p.llm_derived, p.tainted_by_external, entry.seq)
            })
            .map(|entry| &entry.request)
    }

    fn remove_device(&mut self, slug: &str) {
        self.by_trait.retain(|(s, _), _| s != slug);
    }

    fn finish_poll(
        &mut self,
        core: &EngineCore,
        polled_slugs: &[String],
        poll_ok: bool,
        events: &[EngineEvent],
    ) {
        self.by_trait.retain(|(slug, trait_name), entry| {
            if !polled_slugs.iter().any(|s| s == slug) {
                return true;
            }
            match &mut entry.kind {
                PendingCauseKind::Settling => core.is_settling(slug, trait_name),
                PendingCauseKind::Unconfirmed {
                    target,
                    observations_left,
                } => {
                    let matched_emitted = events.iter().any(|ev| {
                        matches!(
                            ev,
                            EngineEvent::Fact {
                                slug: s,
                                trait_name: t,
                                payload,
                            } if s == slug && t == trait_name && progress(trait_name, target, payload, None) == Progress::AtTarget
                        )
                    });
                    if matched_emitted {
                        return false;
                    }
                    if poll_ok && core.device_misses(slug) == 0 && !core.is_deferred(slug) {
                        if core
                            .last_trait_value(slug, trait_name)
                            .is_some_and(|v| progress(trait_name, target, v, None) == Progress::AtTarget)
                        {
                            return false;
                        }
                        *observations_left = observations_left.saturating_sub(1);
                        return *observations_left > 0;
                    }
                    true
                }
            }
        });
    }

    fn finish_push(&mut self, core: &EngineCore, events: &[EngineEvent]) {
        self.by_trait
            .retain(|(slug, trait_name), entry| match &mut entry.kind {
                PendingCauseKind::Settling => core.is_settling(slug, trait_name),
                PendingCauseKind::Unconfirmed {
                    target,
                    observations_left,
                } => {
                    let mut saw_trait = false;
                    for ev in events {
                        if let EngineEvent::Fact {
                            slug: s,
                            trait_name: t,
                            payload,
                        } = ev
                        {
                            if s == slug && t == trait_name {
                                if progress(trait_name, target, payload, None) == Progress::AtTarget
                                {
                                    return false;
                                }
                                saw_trait = true;
                            }
                        }
                    }
                    if saw_trait {
                        *observations_left = observations_left.saturating_sub(1);
                        return *observations_left > 0;
                    }
                    true
                }
            });
    }
}

/// A plugin, run by the host engine, as a `wrath_core::Adapter`.
pub struct PluginAdapter {
    manifest: AdapterManifest,
    derived: Arc<Derived>,
    codec: Arc<dyn CodecRunner>,
    transport: Arc<dyn Transport>,
    clock: Arc<dyn Clock>,
    kv: Arc<dyn KvBackend>,
    targets: Vec<Target>,
    ticks: Ticks,
    discovery_rx: Option<tokio::sync::Mutex<mpsc::Receiver<DiscoveryInjection>>>,
    discovery_wait: Duration,
    things: Mutex<HashMap<String, ThingId>>,
}

impl PluginAdapter {
    /// The plugin `derived` (version `version`) with its `codec`, reaching devices through
    /// `transport`, remembering them in `kv`, probing `targets`.
    pub fn new(
        derived: Derived,
        version: &str,
        codec: Arc<dyn CodecRunner>,
        transport: Arc<dyn Transport>,
        kv: Arc<dyn KvBackend>,
        targets: Vec<Target>,
    ) -> Result<Self, EngineError> {
        let manifest = derived.adapter_manifest(version);
        manifest
            .validate()
            .map_err(|e| EngineError(e.to_string()))?;
        let every = Duration::from_secs(u64::from(derived.poll.every_secs));
        Ok(Self {
            manifest,
            derived: Arc::new(derived),
            codec,
            transport,
            clock: Arc::new(SystemClock::default()),
            kv,
            targets,
            ticks: Ticks::Every(every),
            discovery_rx: None,
            discovery_wait: DISCOVERY_WAIT,
            things: Mutex::new(HashMap::new()),
        })
    }

    /// With `clock` instead of the computer's.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Collects broadcast replies for `wait` instead of [`DISCOVERY_WAIT`] (never longer).
    pub fn with_discovery_wait(mut self, wait: Duration) -> Self {
        self.discovery_wait = wait.min(DISCOVERY_WAIT);
        self
    }

    /// Ticks only when the returned handle says so.
    pub fn with_manual_ticks(mut self) -> (Self, TickHandle) {
        let (tx, rx) = mpsc::channel(16);
        self.ticks = Ticks::Manual(tokio::sync::Mutex::new(rx));
        (self, TickHandle(tx))
    }

    /// Returns a [`DiscoveryHandle`] for feeding matched mDNS or SSDP endpoints into this plugin.
    pub fn with_discovery_handle(mut self) -> (Self, DiscoveryHandle) {
        let (tx, rx) = mpsc::channel(32);
        self.discovery_rx = Some(tokio::sync::Mutex::new(rx));
        (self, DiscoveryHandle(tx))
    }

    fn path(&self, slug: &str) -> Option<Path> {
        Path::new(format!("{}/{slug}", self.manifest.owned_prefix.as_str())).ok()
    }

    fn kv_bytes(&self) -> u32 {
        self.manifest
            .sandbox
            .iter()
            .find_map(|c| match c {
                SandboxCapability::Kv { max_bytes } => Some(*max_bytes),
                _ => None,
            })
            .unwrap_or(0)
    }

    fn apply(
        &self,
        ctx: &AdapterContext,
        events: &[EngineEvent],
        cause: Option<&Event>,
        pending_causes: &mut PendingCauses,
    ) {
        for event in events {
            match event {
                EngineEvent::Mount { slug, profile, .. } => {
                    let (Some(path), Some(profile)) =
                        (self.path(slug), self.derived.profiles.get(profile))
                    else {
                        continue;
                    };
                    let mut emits = profile.emits();
                    emits.push(
                        SchemaName::parse(ADAPTER_ERROR_SCHEMA).expect("static schema is valid"),
                    );
                    match ctx.register_thing(path.clone(), emits, profile.accepts()) {
                        Ok(thing) => {
                            self.things.lock().insert(slug.clone(), thing);
                        }
                        Err(err) => {
                            tracing::warn!(%path, error = %err, "could not add a plugin's device to the hub");
                        }
                    }
                }
                EngineEvent::Unmount { slug } => {
                    if let Some(path) = self.path(slug) {
                        let _ = ctx.unmount_owned(&path);
                    }
                    self.things.lock().remove(slug);
                    pending_causes.remove_device(slug);
                }
                EngineEvent::Fact {
                    slug,
                    trait_name,
                    payload,
                } => {
                    let thing = self.things.lock().get(slug).copied();
                    let (Some(thing), Some(path)) = (thing, self.path(slug)) else {
                        continue;
                    };
                    let Ok(schema) = SchemaName::parse(format!("{trait_name}@1")) else {
                        continue;
                    };
                    let effective_cause =
                        cause.or_else(|| pending_causes.cause_for(slug, trait_name));
                    let fact = match effective_cause {
                        Some(request) => Event::derived_from(
                            request,
                            thing,
                            path.clone(),
                            schema,
                            payload.clone(),
                            EventKind::Fact,
                            self.manifest.principal.clone(),
                            Origin::Adapter,
                        ),
                        None => Event::fact(
                            thing,
                            path.clone(),
                            schema,
                            payload.clone(),
                            self.manifest.principal.clone(),
                            Origin::Adapter,
                        ),
                    };
                    if let Err(err) = ctx.emit(fact) {
                        tracing::debug!(%path, error = %err, "a plugin's fact was not published");
                    }
                }
            }
        }
    }

    fn sync_health(
        &self,
        ctx: &AdapterContext,
        health: &mut HealthTracker,
        core: &EngineCore,
        network_outcome: Option<Result<(), String>>,
    ) {
        let report = match (network_outcome, core.codec_degraded_reason()) {
            (Some(Err(reason)), _) => {
                HealthReport::disconnected(self.manifest.name.clone(), reason)
            }
            (_, Some(reason)) => HealthReport::degraded(self.manifest.name.clone(), reason),
            (Some(Ok(())), None) => HealthReport::running(self.manifest.name.clone()),
            (None, None) => {
                if health
                    .last()
                    .is_some_and(|last| last.status == HealthStatus::Degraded)
                {
                    HealthReport::running(self.manifest.name.clone())
                } else {
                    return;
                }
            }
        };
        if let Some(report) = health.record(report) {
            wrath_adapter_sdk::health::publish_health_quietly(ctx, &report);
        }
    }

    async fn serve(
        &self,
        ctx: &AdapterContext,
        core: &mut EngineCore,
        health: &mut HealthTracker,
        pending_causes: &mut PendingCauses,
        delivery: wrath_core::Delivery,
    ) {
        let event = delivery.event;
        if matches!(event.kind, EventKind::Request { .. }) {
            let prefix = format!("{}/", self.manifest.owned_prefix.as_str());
            let slug = event
                .path
                .as_str()
                .strip_prefix(&prefix)
                .filter(|s| !s.is_empty() && !s.contains('/'))
                .map(str::to_string);
            let trait_name = event.schema.family().to_string();
            let target = normalise_command(&self.derived, &trait_name, &event.payload).payload;
            let (events, answer) = match slug.as_deref() {
                Some(slug) => {
                    core.command(self.transport.as_ref(), slug, &event.schema, &event.payload)
                        .await
                }
                None => (
                    Vec::new(),
                    Answer::refused(
                        codes::DEVICE_UNREACHABLE,
                        format!("{} has no device here", self.derived.name),
                    ),
                ),
            };
            self.apply(ctx, &events, Some(&event), pending_causes);
            if let Some(slug) = slug.as_deref() {
                pending_causes.record_after_command(
                    core,
                    self.derived.poll.confirm,
                    slug,
                    &trait_name,
                    target,
                    &answer,
                    &event,
                );
            }
            self.sync_health(ctx, health, core, None);
            let (schema, payload) = match answer {
                Answer::State(payload) => (event.schema.clone(), payload),
                Answer::Refused { code, message } => (
                    SchemaName::parse(ADAPTER_ERROR_SCHEMA).expect("static schema is valid"),
                    json!({ "ok": false, "code": code, "message": message }),
                ),
            };
            let response = Event::response_to(
                &event,
                schema,
                payload,
                self.manifest.principal.clone(),
                Origin::Adapter,
            );
            if let Err(err) = ctx.emit(response) {
                tracing::warn!(path = %event.path, error = %err, "a plugin's answer was not delivered");
            }
        }
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
    }

    async fn run_tick(
        &self,
        ctx: &AdapterContext,
        core: &mut EngineCore,
        requests: &Subscription,
        health: &mut HealthTracker,
        pending_causes: &mut PendingCauses,
    ) {
        let timeout = self.derived.request_timeout;
        // Whether anything the plugin reaches answered this tick, for its connection health.
        let mut heard = false;
        let mut missed: Option<String> = None;
        let mut outcome = |result: Result<Option<u16>, &TransportError>| match result {
            Ok(None) => heard = true,
            Ok(Some(status)) => missed = Some(format!("HTTP {status}")),
            Err(err) => missed = Some(err.to_string()),
        };
        match core.plan_tick() {
            TickPlan::Idle => {}
            TickPlan::Discovery(jobs) => {
                let mut jobs = VecDeque::from(jobs);
                while let Some(job) = jobs.pop_front() {
                    match job {
                        DiscoveryJob::Broadcast { payload } => {
                            let PluginTransport::Udp { port } = self.derived.transport else {
                                continue;
                            };
                            tokio::select! {
                                biased;
                                Some(delivery) = requests.recv() => self.serve(ctx, core, health, pending_causes, delivery).await,
                                result = self.transport.broadcast(port, &payload, self.discovery_wait) => {
                                    match &result {
                                        Ok(replies) if !replies.is_empty() => outcome(Ok(None)),
                                        Ok(_) => {}
                                        Err(err) => outcome(Err(err)),
                                    }
                                    let events = core.apply_broadcast(result);
                                    self.apply(ctx, &events, None, pending_causes);
                                    jobs.extend(core.take_asks());
                                }
                            }
                        }
                        DiscoveryJob::Probe { target, wire } => {
                            tokio::select! {
                                biased;
                                Some(delivery) = requests.recv() => self.serve(ctx, core, health, pending_causes, delivery).await,
                                result = self.transport.exchange(&wire, timeout) => {
                                    outcome(result.as_ref().map(Reply::failed_status));
                                    let events = core.apply_probe(target.as_ref(), result);
                                    self.apply(ctx, &events, None, pending_causes);
                                    jobs.extend(core.take_asks());
                                }
                            }
                        }
                        DiscoveryJob::Ask {
                            asked,
                            target,
                            wire,
                        } => {
                            tokio::select! {
                                biased;
                                Some(delivery) = requests.recv() => {
                                    // Asked again next tick: the request comes first.
                                    self.serve(ctx, core, health, pending_causes, delivery).await;
                                    core.ask_later(asked, target);
                                }
                                result = self.transport.exchange(&wire, timeout) => {
                                    match &result {
                                        Ok(reply) if reply.failed_status().is_none() => outcome(Ok(None)),
                                        // The service answered: this one is not a device here.
                                        Ok(_) => {}
                                        Err(err) => outcome(Err(err)),
                                    }
                                    let events = core.apply_asked(&asked, target.as_ref(), result);
                                    self.apply(ctx, &events, None, pending_causes);
                                }
                            }
                        }
                    }
                }
            }
            TickPlan::Poll(jobs) => {
                let mut timeouts = 0;
                for (index, job) in jobs.iter().enumerate() {
                    // Two timeouts end the tick; the rest go first next time.
                    if timeouts >= 2 {
                        core.defer(&jobs[index..]);
                        break;
                    }
                    tokio::select! {
                        biased;
                        Some(delivery) = requests.recv() => {
                            // A request never waits behind a poll: this poll is dropped and
                            // its devices are read first next tick.
                            self.serve(ctx, core, health, pending_causes, delivery).await;
                            core.defer(std::slice::from_ref(job));
                        }
                        result = self.transport.exchange(&job.wire, timeout) => {
                            if matches!(result, Err(TransportError::Timeout)) {
                                timeouts += 1;
                            }
                            outcome(result.as_ref().map(Reply::failed_status));
                            let poll_ok = result
                                .as_ref()
                                .is_ok_and(|reply| reply.failed_status().is_none());
                            let events = core.apply_poll(job, result);
                            self.apply(ctx, &events, None, pending_causes);
                            pending_causes.finish_poll(core, &job.slugs, poll_ok, &events);
                        }
                    }
                }
            }
        }
        let network_outcome = if heard { Some(Ok(())) } else { missed.map(Err) };
        self.sync_health(ctx, health, core, network_outcome);
    }
}

#[async_trait]
impl Adapter for PluginAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let store = KvStore::open(self.kv_bytes(), Arc::clone(&self.kv));
        let mut core = EngineCore::new(
            Arc::clone(&self.derived),
            Arc::clone(&self.codec),
            Arc::clone(&self.clock),
            store,
            self.targets.clone(),
        )
        .map_err(|e| CoreError::Adapter(e.to_string()))?;
        let mut pending_causes = PendingCauses::default();
        let restored = core.restore();
        self.apply(&ctx, &restored, None, &mut pending_causes);
        let mut health = HealthTracker::new(self.manifest.name.clone());

        let (push_tx, mut push_rx) = mpsc::channel::<PushFrame>(128);
        let mut active_streams: BTreeSet<Option<String>> = BTreeSet::new();
        let stream_shutdown = shutdown.clone();
        let ensure_streams = |core: &EngineCore, active: &mut BTreeSet<Option<String>>| {
            if self.derived.http.stream.is_none() {
                return;
            }
            let hosts: BTreeSet<Option<String>> = match &self.derived.transport {
                PluginTransport::CloudHttp { .. } => [None].into_iter().collect(),
                _ => core
                    .devices()
                    .into_iter()
                    .filter_map(|d| d.host)
                    .map(Some)
                    .collect(),
            };
            for host in hosts {
                if active.contains(&host) {
                    continue;
                }
                match core.stream_target(host.as_deref()) {
                    Ok(Some(target)) => {
                        if self.transport.open_push_stream(
                            target.kind,
                            target.url,
                            target.headers,
                            host.clone(),
                            push_tx.clone(),
                            stream_shutdown.clone(),
                        ) {
                            active.insert(host);
                        }
                    }
                    Ok(None) => {}
                    Err(message) => {
                        tracing::warn!(
                            plugin = %self.derived.id,
                            host = ?host,
                            %message,
                            "cannot start push stream"
                        );
                    }
                }
            }
        };
        ensure_streams(&core, &mut active_streams);

        let glob = PathGlob::new(format!("{}/**", self.manifest.owned_prefix.as_str()))?;
        let requests = ctx.subscribe(
            RouteFilter::new(GrantTarget::PathGlob(glob), SchemaPattern::Any).with_retained(false),
            DeliveryClass::Reliable { capacity: 128 },
        );
        let mut interval = match &self.ticks {
            Ticks::Every(every) => {
                let mut interval = tokio::time::interval(*every);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                Some(interval)
            }
            Ticks::Manual(_) => None,
        };
        let mut manual = match &self.ticks {
            Ticks::Manual(rx) => Some(rx.lock().await),
            Ticks::Every(_) => None,
        };
        let mut discovered = match &self.discovery_rx {
            Some(rx) => Some(rx.lock().await),
            None => None,
        };

        loop {
            let next_tick = async {
                match (&mut interval, &mut manual) {
                    (Some(interval), _) => {
                        interval.tick().await;
                        None
                    }
                    (None, Some(rx)) => match rx.recv().await {
                        Some(done) => Some(done),
                        None => std::future::pending().await,
                    },
                    (None, None) => std::future::pending().await,
                }
            };
            let next_discovered = async {
                match &mut discovered {
                    Some(rx) => match rx.recv().await {
                        Some(item) => item,
                        None => std::future::pending().await,
                    },
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                delivery = requests.recv() => {
                    let Some(delivery) = delivery else { break };
                    self.serve(&ctx, &mut core, &mut health, &mut pending_causes, delivery).await;
                }
                Some(frame) = push_rx.recv() => {
                    let events = core.apply_push_frame(frame.host.as_deref(), &frame.data);
                    self.apply(&ctx, &events, None, &mut pending_causes);
                    pending_causes.finish_push(&core, &events);
                    self.sync_health(&ctx, &mut health, &core, None);
                }
                (ip, port, reply) = next_discovered => {
                    let result = match core.on_discovered_endpoint(ip, port) {
                        Ok(DiscoveryJob::Probe { target, wire }) => {
                            let timeout = self.derived.request_timeout;
                            let probe_res = self.transport.exchange(&wire, timeout).await;
                            let events = core.apply_probe(target.as_ref(), probe_res);
                            self.apply(&ctx, &events, None, &mut pending_causes);
                            self.sync_health(&ctx, &mut health, &core, None);
                            ensure_streams(&core, &mut active_streams);
                            Ok(())
                        }
                        Ok(DiscoveryJob::Broadcast { .. } | DiscoveryJob::Ask { .. }) => Ok(()),
                        Err(err) => Err(err),
                    };
                    let _ = reply.send(result);
                }
                done = next_tick => {
                    self.run_tick(&ctx, &mut core, &requests, &mut health, &mut pending_causes).await;
                    ensure_streams(&core, &mut active_streams);
                    if let Some(done) = done {
                        let _ = done.send(());
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kv::MemoryKv;
    use crate::manifest::PluginManifest;
    use crate::psychoscript::PsychoScriptCodec;

    #[test]
    fn commands_follow_writable_catalog_bounds_and_aliases() {
        let derived = PluginManifest::parse(include_str!("../tests/fixtures/shelly/plugin.toml"))
            .unwrap()
            .derive()
            .unwrap();
        let command = |name, value| normalise_command(&derived, name, &value).payload;
        for spec in wrath_traits::PLUGIN_PROFILES {
            for field in spec
                .fields
                .iter()
                .filter(|f| f.writable && f.bounds() == Some(UnitFloat::BOUNDS))
            {
                for (input, expected) in [(-1., 0.), (0.6, 0.6), (2., 1.)] {
                    let result = command(spec.name, json!({(field.canonical):input}));
                    assert_eq!(
                        field.read_f64(&result),
                        Some(expected),
                        "{}.{}",
                        spec.name,
                        field.canonical
                    );
                }
            }
        }
        assert_eq!(command("fan", json!({"speed":120})), json!({"speed":100.0}));
        assert_eq!(command("fan", json!({"speed":42})), json!({"speed":42.0}));
        assert_eq!(
            command(
                "thermostat",
                json!({"heat_celsius":19, "cool_celsius":25, "target_mode":"auto"})
            ),
            json!({"heat_setpoint_celsius":19, "cool_setpoint_celsius":25, "mode":"auto"})
        );
        assert_eq!(
            command("color", json!({"r":300,"g":2,"b":-5})),
            json!({"r":255,"g":2,"b":0})
        );
        assert_eq!(command("custom", json!({"level":42})), json!({"level":42}));
    }

    #[test]
    fn blind_confirmation_tracks_the_observed_axis_for_each_target() {
        for (key, axis) in [
            ("target_position", "position"),
            ("target_tilt", "tilt"),
            ("vertical_tilt", "vertical_tilt"),
            ("target_vertical_tilt", "vertical_tilt"),
        ] {
            let request = json!({(key):0.7});
            let check = |value| {
                progress(
                    "blind",
                    &request,
                    &json!({(axis):value}),
                    Some(&json!({(axis):0.2})),
                )
            };
            assert_eq!(check(0.69), Progress::AtTarget);
            assert_eq!(check(0.4), Progress::Moving);
            assert_eq!(check(0.1), Progress::NotMoving);
        }
        let request = json!({"target_position":1, "target_tilt":0.3});
        assert_eq!(
            progress(
                "blind",
                &request,
                &json!({"position":1,"target_tilt":0.3}),
                None
            ),
            Progress::NotMoving
        );
    }

    #[test]
    fn read_back_uses_the_field_units_and_requires_requested_setpoints() {
        let check = |family, request, state| progress(family, &request, &state, None);
        assert_eq!(
            check("fan", json!({"speed":50}), json!({"speed":51})),
            Progress::AtTarget
        );
        assert_eq!(
            check("fan", json!({"speed":50}), json!({"speed":53})),
            Progress::NotMoving
        );
        let request = json!({"heat_celsius":19.25, "cool_setpoint_celsius":25});
        for (report, expected) in [
            (
                json!({"heat_setpoint_celsius":19, "cooling_threshold":25}),
                Progress::AtTarget,
            ),
            (
                json!({"heat_celsius":19, "cool_celsius":25.26}),
                Progress::NotMoving,
            ),
            (json!({"heat_celsius":19}), Progress::NotMoving),
        ] {
            assert_eq!(check("thermostat", request.clone(), report), expected);
        }
    }

    fn sensor_core() -> (EngineCore, Device) {
        let toml = r#"
id = "push-only"
name = "Push Only"
category = "sensors"
summary = "Push-only WebSocket sensor"

[http]
port = 8080
stream = { kind = "ws", path = "/ws" }

[discovery]
probe = "/info"
mdns = "_push._tcp"

[profiles]
sensor = ["motion"]
"#;
        let script = r#"
function identify(reply) {
    return [{ id: "s1", name: "Sensor 1", profile: "sensor" }];
}
function decodeEvent(dev, raw) {
    return { motion: true };
}
"#;
        let derived = Arc::new(PluginManifest::parse(toml).unwrap().derive().unwrap());
        let codec = PsychoScriptCodec::compile(script, &derived).unwrap();
        let clock = Arc::new(ManualClock::new(1_000, 1));
        let target = Target::new("Sensor 1", "192.168.1.50");
        let mut core = EngineCore::new(
            derived,
            Arc::new(codec),
            clock,
            KvStore::open(64 * 1024, Arc::new(MemoryKv::new())),
            vec![target.clone()],
        )
        .unwrap();
        let _ = core.apply_probe(
            Some(&target),
            Ok(Reply::Http {
                status: 200,
                body: b"{}".to_vec(),
            }),
        );
        let dev = core
            .devices()
            .into_iter()
            .next()
            .expect("discovered device");

        (core, dev)
    }

    #[test]
    fn missed_and_offline_reports_stop_tracking_a_moving_device() {
        let (mut core, dev) = sensor_core();
        let slug = &dev.slug;
        let moving = || PollState::Settling {
            settle: Settle {
                trait_name: "motion".to_string(),
                target: json!(true),
                reads_left: SETTLE_READS,
            },
            next_tick: None,
        };
        assert_eq!(core.reported(slug, FactMap::new()).len(), 1);
        core.devices.get_mut(slug).unwrap().poll = moving();
        assert!(core.missed(slug).is_empty());
        assert!(core.is_settling(slug, "motion"));
        assert!(!core.devices[slug].poll.due(core.tick));
        assert!(core.devices[slug].poll.due(core.tick + 2));

        for _ in 1..core.derived.poll.stale_after {
            let _ = core.missed(slug);
        }
        assert!(matches!(
            core.devices[slug].availability,
            Availability::Down { .. }
        ));
        assert!(!core.is_settling(slug, "motion"));
        assert!(core.missed(slug).is_empty());

        assert_eq!(core.reported(slug, FactMap::new()).len(), 1);
        assert!(matches!(core.devices[slug].poll, PollState::Ready));
        core.devices.get_mut(slug).unwrap().poll = moving();
        let offline = FactMap::from([("availability".into(), json!({"status":"down"}))]);
        assert_eq!(core.reported(slug, offline.clone()).len(), 1);
        assert!(!core.is_settling(slug, "motion"));
        assert!(core.reported(slug, offline).is_empty());
        assert_eq!(core.device_misses(slug), 1);
        assert!(core.devices[slug].poll.due(core.tick));
    }

    #[test]
    fn codec_health_reports_repeated_failures_and_clears_on_success() {
        let (mut core, _) = sensor_core();
        let err = CodecError::Malformed("invalid reply".into());
        core.record_codec_failure(&err);
        assert_eq!(core.codec_failures(), 1);
        assert!(core.codec_degraded_reason().is_none());
        core.record_codec_failure(&err);
        assert_eq!(core.codec_failures(), 2);
        assert!(core.codec_degraded_reason().is_some());
        core.record_codec_success();
        assert_eq!(core.codec_failures(), 0);
        assert!(core.codec_degraded_reason().is_none());
    }

    #[test]
    fn push_only_http_stream_skips_poll_without_error() {
        let (mut core, dev) = sensor_core();
        assert_eq!(core.poll_wire(&dev), Ok(None));
        assert!(core.plan_poll().is_empty());
    }
}
