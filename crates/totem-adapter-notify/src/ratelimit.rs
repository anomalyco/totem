//! Bounded, thread-safe per-`(principal, channel)` token-bucket rate limiting with dedup.
//!
//! Design goals:
//! - **Bounded memory**: at most `max_channels` buckets and `max_dedup_entries` dedup keys.
//!   Expired dedup keys and least-recently-used buckets are evicted deterministically.
//! - **Urgent punch-through**: `Urgent` deliveries draw from a separate bounded reserve so
//!   an emergency notification still lands while normal traffic saturates the main bucket,
//!   yet the reserve itself is finite so a hostile Flow cannot send unbounded urgent spam.
//! - **Nothing is committed before delivery**: [`RateLimiter::check_and_reserve`] only
//!   *checks* the dedup window and hands back a [`RateReservation`]; the dedup key is
//!   committed with [`RateLimiter::commit_dedup`] only after the sink acknowledged the
//!   delivery, and a failed delivery is released with [`RateLimiter::refund`] so a transient
//!   upstream error never burns a token or suppresses a legitimate retry.
//! - **Per-principal isolation (M9)**: buckets and dedup entries are keyed by the emitting
//!   principal as well as the channel, so one principal can neither starve another principal's
//!   channel budget nor suppress another principal's notification with a guessed `dedup_key`.
//! - **Deterministic tests**: the clock is injectable (`RateClock`), so refill, dedup expiry
//!   and eviction can be exercised without sleeping.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::schemas::NotifyPriority;

const MAX_RETRY_AFTER_MS: u64 = 60_000;
const MAX_DEDUP_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Clock abstraction used by [`RateLimiter`] (injectable for deterministic tests).
pub type RateClock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// Tunables for [`RateLimiter`].
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Burst capacity of the normal per-channel bucket.
    pub capacity: u32,
    /// Token refill rate (tokens per second) applied to both buckets.
    pub refill_per_sec: f64,
    /// Separate bounded reserve drawn by `Urgent` notifications.
    pub urgent_reserve: u32,
    /// How long a `dedup_key` suppresses duplicates on the same channel.
    pub dedup_ttl: Duration,
    /// Maximum number of channel buckets kept in memory.
    pub max_channels: usize,
    /// Maximum number of dedup keys kept in memory.
    pub max_dedup_entries: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            capacity: 30,
            refill_per_sec: 1.0,
            urgent_reserve: 5,
            dedup_ttl: Duration::from_secs(60),
            max_channels: 256,
            max_dedup_entries: 1024,
        }
    }
}

impl RateLimitConfig {
    /// Creates a configuration with an explicit burst capacity, refill rate and urgent reserve.
    pub fn new(capacity: u32, refill_per_sec: f64, urgent_reserve: u32) -> Self {
        Self {
            capacity,
            refill_per_sec,
            urgent_reserve,
            ..Self::default()
        }
    }
}

/// Which pool a [`RateReservation`] drew its token from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RatePool {
    /// The normal per-channel bucket.
    Normal,
    /// The bounded `Urgent` reserve.
    Urgent,
}

/// Proof that [`RateLimiter::check_and_reserve`] consumed exactly one token.
///
/// The caller must either call [`RateLimiter::refund`] with it after a failed delivery or
/// drop it after a successful one; dropping it without a refund simply keeps the token spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateReservation {
    principal: String,
    channel: String,
    pool: RatePool,
}

impl RateReservation {
    /// Principal whose bucket was charged.
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// Channel whose bucket was charged.
    pub fn channel(&self) -> &str {
        &self.channel
    }

    /// Pool the token was taken from.
    pub fn pool(&self) -> RatePool {
        self.pool
    }
}

/// Outcome of asking the limiter whether a notification may be sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Send the notification; the reservation holds one consumed token that can be refunded.
    Allowed(RateReservation),
    /// The request duplicates a recently delivered `dedup_key`; suppress it.
    Deduplicated,
    /// The channel is saturated; retry after roughly `retry_after_ms` milliseconds.
    RateLimited { retry_after_ms: u64 },
}

type BucketKey = (String, String);
type DedupKey = (String, String, String);

struct Bucket {
    tokens: f64,
    urgent_tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

impl Bucket {
    fn new(now: Instant, capacity: f64, urgent_capacity: f64) -> Self {
        Self {
            tokens: capacity,
            urgent_tokens: urgent_capacity,
            last_refill: now,
            last_seen: now,
        }
    }
}

struct Inner {
    buckets: BTreeMap<BucketKey, Bucket>,
    dedup: BTreeMap<DedupKey, Instant>,
    dedup_order: VecDeque<(DedupKey, Instant)>,
}

impl Inner {
    fn new() -> Self {
        Self {
            buckets: BTreeMap::new(),
            dedup: BTreeMap::new(),
            dedup_order: VecDeque::new(),
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        while let Some((key, expiry)) = self.dedup_order.front().cloned() {
            if expiry > now {
                break;
            }
            self.dedup_order.pop_front();
            self.remove_if_expiry_unchanged(&key, expiry);
        }
    }

    /// Removes `key` only when the live entry still carries `expiry`.
    ///
    /// L12: a key re-inserted after this queue entry was queued has a later expiry; deleting it
    /// here would silently drop a live dedup entry and let a duplicate through.
    fn remove_if_expiry_unchanged(&mut self, key: &DedupKey, expiry: Instant) {
        if self.dedup.get(key) == Some(&expiry) {
            self.dedup.remove(key);
        }
    }

    fn evict_if_full(&mut self, max_channels: usize) {
        if self.buckets.len() < max_channels {
            return;
        }
        let victim = self
            .buckets
            .iter()
            .min_by_key(|(_, bucket)| bucket.last_seen)
            .map(|(key, _)| key.clone());
        if let Some(victim) = victim {
            self.buckets.remove(&victim);
            self.dedup
                .retain(|key, _| !(key.0 == victim.0 && key.1 == victim.1));
            self.dedup_order
                .retain(|(key, _)| !(key.0 == victim.0 && key.1 == victim.1));
        }
    }

    fn bucket_mut(
        &mut self,
        key: &BucketKey,
        now: Instant,
        capacity: f64,
        urgent_capacity: f64,
        max_channels: usize,
    ) -> &mut Bucket {
        if !self.buckets.contains_key(key) {
            self.evict_if_full(max_channels);
        }
        self.buckets
            .entry(key.clone())
            .or_insert_with(|| Bucket::new(now, capacity, urgent_capacity))
    }
}

/// Thread-safe per-`(principal, channel)` token-bucket limiter with dedup suppression.
pub struct RateLimiter {
    inner: Mutex<Inner>,
    config: RateLimitConfig,
    capacity: f64,
    urgent_capacity: f64,
    refill_per_sec: f64,
    dedup_ttl: Duration,
    max_channels: usize,
    max_dedup_entries: usize,
    clock: RateClock,
}

impl fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimiter")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// Creates a limiter using the process's monotonic clock.
    pub fn new(config: RateLimitConfig) -> Self {
        Self::with_clock(config, Instant::now)
    }

    /// Creates a limiter with an injected clock (deterministic tests, virtual time).
    pub fn with_clock<F>(config: RateLimitConfig, clock: F) -> Self
    where
        F: Fn() -> Instant + Send + Sync + 'static,
    {
        let refill_per_sec = if config.refill_per_sec.is_finite() {
            config.refill_per_sec.max(0.0)
        } else {
            0.0
        };
        let dedup_ttl = config.dedup_ttl.min(MAX_DEDUP_TTL);
        Self {
            inner: Mutex::new(Inner::new()),
            capacity: f64::from(config.capacity.max(1)),
            urgent_capacity: f64::from(config.urgent_reserve),
            refill_per_sec,
            dedup_ttl,
            max_channels: config.max_channels.max(1),
            max_dedup_entries: config.max_dedup_entries.max(1),
            config,
            clock: Arc::new(clock),
        }
    }

    /// Returns the configuration this limiter was built from.
    pub fn config(&self) -> &RateLimitConfig {
        &self.config
    }

    /// Returns the number of live channel buckets (bounded by `max_channels`).
    pub fn tracked_channels(&self) -> usize {
        self.inner.lock().buckets.len()
    }

    /// Returns the number of live dedup keys (bounded by `max_dedup_entries`).
    pub fn tracked_dedup_entries(&self) -> usize {
        self.inner.lock().dedup.len()
    }

    /// Checks the dedup window and consumes one token, returning a [`RateReservation`].
    ///
    /// The dedup key is **not** recorded here: only a delivery the sink acknowledged may
    /// suppress future duplicates, so the caller must call [`Self::commit_dedup`] after a
    /// successful send and [`Self::refund`] after a failed one.
    ///
    /// Dedup is checked before rate limiting so a retried duplicate is always answered with
    /// [`RateLimitDecision::Deduplicated`] rather than a spurious `RateLimited`.
    pub fn check_and_reserve(
        &self,
        principal: &str,
        channel: &str,
        priority: NotifyPriority,
        dedup_key: Option<&str>,
    ) -> RateLimitDecision {
        let now = (self.clock)();
        let mut inner = self.inner.lock();
        inner.prune_expired(now);

        let bucket_key = (principal.to_string(), channel.to_string());

        if let Some(key) = dedup_key {
            let key = (principal.to_string(), channel.to_string(), key.to_string());
            if let Some(&expiry) = inner.dedup.get(&key) {
                if expiry > now {
                    if let Some(bucket) = inner.buckets.get_mut(&bucket_key) {
                        bucket.last_seen = now;
                    }
                    return RateLimitDecision::Deduplicated;
                }
                inner.dedup.remove(&key);
            }
        }

        let capacity = self.capacity;
        let urgent_capacity = self.urgent_capacity;
        let refill_per_sec = self.refill_per_sec;
        let bucket = inner.bucket_mut(
            &bucket_key,
            now,
            capacity,
            urgent_capacity,
            self.max_channels,
        );
        refill(bucket, now, refill_per_sec, capacity, urgent_capacity);
        bucket.last_seen = now;

        let pool = if priority.is_urgent() && bucket.urgent_tokens >= 1.0 {
            bucket.urgent_tokens -= 1.0;
            Some(RatePool::Urgent)
        } else if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Some(RatePool::Normal)
        } else {
            None
        };

        match pool {
            Some(pool) => RateLimitDecision::Allowed(RateReservation {
                principal: bucket_key.0,
                channel: bucket_key.1,
                pool,
            }),
            None => RateLimitDecision::RateLimited {
                retry_after_ms: retry_after_ms(1.0 - bucket.tokens, refill_per_sec),
            },
        }
    }

    /// Records `dedup_key` as delivered so identical requests are suppressed for `dedup_ttl`.
    ///
    /// MUST only be called after the sink returned success.
    pub fn commit_dedup(&self, principal: &str, channel: &str, dedup_key: &str) {
        let now = (self.clock)();
        let mut inner = self.inner.lock();
        inner.prune_expired(now);

        let key = (
            principal.to_string(),
            channel.to_string(),
            dedup_key.to_string(),
        );
        let expiry = now + self.dedup_ttl;
        inner.dedup.insert(key.clone(), expiry);
        inner.dedup_order.push_back((key, expiry));

        while inner.dedup_order.len() > self.max_dedup_entries {
            let Some((oldest, oldest_expiry)) = inner.dedup_order.pop_front() else {
                break;
            };
            inner.remove_if_expiry_unchanged(&oldest, oldest_expiry);
        }
    }

    /// Returns a token taken by [`Self::check_and_reserve`] after a failed delivery.
    ///
    /// This keeps a transient upstream error from permanently burning rate limit budget.
    pub fn refund(&self, reservation: RateReservation) {
        let now = (self.clock)();
        let mut inner = self.inner.lock();
        let capacity = self.capacity;
        let urgent_capacity = self.urgent_capacity;
        let key = (reservation.principal, reservation.channel);
        if let Some(bucket) = inner.buckets.get_mut(&key) {
            match reservation.pool {
                RatePool::Urgent => {
                    bucket.urgent_tokens = (bucket.urgent_tokens + 1.0).min(urgent_capacity);
                }
                RatePool::Normal => {
                    bucket.tokens = (bucket.tokens + 1.0).min(capacity);
                }
            }
            bucket.last_seen = now;
        }
    }
}

fn refill(
    bucket: &mut Bucket,
    now: Instant,
    refill_per_sec: f64,
    capacity: f64,
    urgent_capacity: f64,
) {
    let elapsed = now
        .saturating_duration_since(bucket.last_refill)
        .as_secs_f64();
    if elapsed > 0.0 {
        bucket.tokens = (bucket.tokens + elapsed * refill_per_sec).min(capacity);
        bucket.urgent_tokens =
            (bucket.urgent_tokens + elapsed * refill_per_sec).min(urgent_capacity);
        bucket.last_refill = now;
    }
}

fn retry_after_ms(missing_tokens: f64, refill_per_sec: f64) -> u64 {
    if refill_per_sec <= 0.0 {
        return MAX_RETRY_AFTER_MS;
    }
    let millis = (missing_tokens.max(0.0) / refill_per_sec * 1000.0).ceil();
    if !millis.is_finite() {
        return MAX_RETRY_AFTER_MS;
    }
    (millis as u64).clamp(1, MAX_RETRY_AFTER_MS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct FakeClock {
        base: Instant,
        offset_ms: Arc<AtomicU64>,
    }

    impl FakeClock {
        fn new() -> Self {
            Self {
                base: Instant::now(),
                offset_ms: Arc::new(AtomicU64::new(0)),
            }
        }

        fn clock(&self) -> RateClock {
            let base = self.base;
            let offset = Arc::clone(&self.offset_ms);
            Arc::new(move || base + Duration::from_millis(offset.load(Ordering::SeqCst)))
        }

        fn advance(&self, millis: u64) {
            self.offset_ms.fetch_add(millis, Ordering::SeqCst);
        }
    }

    fn limiter(capacity: u32, urgent: u32, refill: f64, ttl_secs: u64) -> (FakeClock, RateLimiter) {
        let fake = FakeClock::new();
        let cfg = RateLimitConfig {
            capacity,
            refill_per_sec: refill,
            urgent_reserve: urgent,
            dedup_ttl: Duration::from_secs(ttl_secs),
            max_channels: 4,
            max_dedup_entries: 8,
        };
        let limiter = RateLimiter::with_clock(cfg, {
            let clock = fake.clock();
            move || clock()
        });
        (fake, limiter)
    }

    fn allowed(decision: RateLimitDecision) -> bool {
        matches!(decision, RateLimitDecision::Allowed(_))
    }

    #[test]
    fn burst_then_refill() {
        let (fake, limiter) = limiter(2, 0, 1.0, 60);
        assert!(allowed(limiter.check_and_reserve(
            "/principals/a",
            "a",
            NotifyPriority::Default,
            None
        )));
        assert!(allowed(limiter.check_and_reserve(
            "/principals/a",
            "a",
            NotifyPriority::Default,
            None
        )));
        assert!(matches!(
            limiter.check_and_reserve("/principals/a", "a", NotifyPriority::Default, None),
            RateLimitDecision::RateLimited { .. }
        ));

        fake.advance(1_000);
        assert!(allowed(limiter.check_and_reserve(
            "/principals/a",
            "a",
            NotifyPriority::Default,
            None
        )));
    }

    #[test]
    fn urgent_reserve_is_separate_and_bounded() {
        let (_fake, limiter) = limiter(1, 2, 0.0, 60);
        assert!(allowed(limiter.check_and_reserve(
            "/principals/a",
            "a",
            NotifyPriority::Default,
            None
        )));
        assert!(matches!(
            limiter.check_and_reserve("/principals/a", "a", NotifyPriority::Default, None),
            RateLimitDecision::RateLimited { .. }
        ));
        assert!(allowed(limiter.check_and_reserve(
            "/principals/a",
            "a",
            NotifyPriority::Urgent,
            None
        )));
        assert!(allowed(limiter.check_and_reserve(
            "/principals/a",
            "a",
            NotifyPriority::Urgent,
            None
        )));
        assert!(matches!(
            limiter.check_and_reserve("/principals/a", "a", NotifyPriority::Urgent, None),
            RateLimitDecision::RateLimited { .. }
        ));
    }

    #[test]
    fn dedup_suppresses_then_expires() {
        let (fake, limiter) = limiter(10, 0, 0.0, 5);
        let principal = "/principals/a";
        assert!(allowed(limiter.check_and_reserve(
            principal,
            "a",
            NotifyPriority::Default,
            Some("k")
        )));
        // Nothing is suppressed until the delivery is committed.
        assert!(allowed(limiter.check_and_reserve(
            principal,
            "a",
            NotifyPriority::Default,
            Some("k")
        )));
        limiter.commit_dedup(principal, "a", "k");

        assert_eq!(
            limiter.check_and_reserve(principal, "a", NotifyPriority::Default, Some("k")),
            RateLimitDecision::Deduplicated
        );
        assert!(allowed(limiter.check_and_reserve(
            principal,
            "b",
            NotifyPriority::Default,
            Some("k")
        )));

        fake.advance(5_001);
        assert!(allowed(limiter.check_and_reserve(
            principal,
            "a",
            NotifyPriority::Default,
            Some("k")
        )));
    }

    #[test]
    fn refund_returns_the_token_to_the_pool_it_came_from() {
        let (_fake, limiter) = limiter(1, 1, 0.0, 60);
        let principal = "/principals/a";

        let normal = limiter.check_and_reserve(principal, "a", NotifyPriority::Default, None);
        let RateLimitDecision::Allowed(normal) = normal else {
            panic!("first delivery must be allowed");
        };
        assert_eq!(normal.pool(), RatePool::Normal);
        assert!(matches!(
            limiter.check_and_reserve(principal, "a", NotifyPriority::Default, None),
            RateLimitDecision::RateLimited { .. }
        ));
        limiter.refund(normal);
        assert!(allowed(limiter.check_and_reserve(
            principal,
            "a",
            NotifyPriority::Default,
            None
        )));

        let urgent = limiter.check_and_reserve(principal, "a", NotifyPriority::Urgent, None);
        let RateLimitDecision::Allowed(urgent) = urgent else {
            panic!("urgent delivery must be allowed");
        };
        assert_eq!(urgent.pool(), RatePool::Urgent);
        assert!(matches!(
            limiter.check_and_reserve(principal, "a", NotifyPriority::Urgent, None),
            RateLimitDecision::RateLimited { .. }
        ));
        limiter.refund(urgent);
        assert!(allowed(limiter.check_and_reserve(
            principal,
            "a",
            NotifyPriority::Urgent,
            None
        )));
    }

    #[test]
    fn buckets_are_isolated_per_principal() {
        let (_fake, limiter) = limiter(1, 0, 0.0, 600);
        assert!(allowed(limiter.check_and_reserve(
            "/principals/a",
            "a",
            NotifyPriority::Default,
            None
        )));
        // One principal cannot starve another principal's budget on the same channel.
        assert!(matches!(
            limiter.check_and_reserve("/principals/a", "a", NotifyPriority::Default, None),
            RateLimitDecision::RateLimited { .. }
        ));
        assert!(allowed(limiter.check_and_reserve(
            "/principals/b",
            "a",
            NotifyPriority::Default,
            None
        )));
    }

    #[test]
    fn dedup_is_isolated_per_principal() {
        let (_fake, limiter) = limiter(10, 0, 0.0, 600);
        let key = Some("k");
        assert!(allowed(limiter.check_and_reserve(
            "/principals/a",
            "a",
            NotifyPriority::Default,
            key
        )));
        limiter.commit_dedup("/principals/a", "a", "k");

        // The same key from another principal is a different delivery, never a duplicate.
        assert!(allowed(limiter.check_and_reserve(
            "/principals/b",
            "a",
            NotifyPriority::Default,
            key
        )));
        // ...and it cannot suppress the principal that committed it.
        assert_eq!(
            limiter.check_and_reserve("/principals/a", "a", NotifyPriority::Default, key),
            RateLimitDecision::Deduplicated
        );

        limiter.commit_dedup("/principals/b", "a", "k");
        assert_eq!(
            limiter.check_and_reserve("/principals/b", "a", NotifyPriority::Default, key),
            RateLimitDecision::Deduplicated
        );
    }

    #[test]
    fn buckets_and_dedup_are_strictly_bounded() {
        let (_fake, limiter) = limiter(10, 0, 0.0, 600);
        for channel in ["a", "b", "c", "d", "e", "f"] {
            let _ =
                limiter.check_and_reserve("/principals/a", channel, NotifyPriority::Default, None);
        }
        assert!(limiter.tracked_channels() <= 4);

        for index in 0..32u32 {
            let key = format!("k{index}");
            let _ = limiter.check_and_reserve(
                "/principals/a",
                "a",
                NotifyPriority::Default,
                Some(&key),
            );
            limiter.commit_dedup("/principals/a", "a", &key);
        }
        assert!(limiter.tracked_dedup_entries() <= 8);
    }

    #[test]
    fn stale_dedup_order_entries_never_delete_a_reinserted_live_key() {
        let (fake, limiter) = limiter(10, 0, 0.0, 5);
        let principal = "/principals/a";

        limiter.commit_dedup(principal, "a", "k");
        fake.advance(3_000);
        // Re-committing pushes a second queue entry and extends the live expiry to t=8s.
        limiter.commit_dedup(principal, "a", "k");
        // Beyond the FIRST expiry but still inside the second: pruning the stale queue entry
        // must not delete the live dedup key (L12).
        fake.advance(3_500);
        assert_eq!(
            limiter.check_and_reserve(principal, "a", NotifyPriority::Default, Some("k")),
            RateLimitDecision::Deduplicated
        );

        // Once the extended expiry passes, the key really does expire.
        fake.advance(2_000);
        assert!(allowed(limiter.check_and_reserve(
            principal,
            "a",
            NotifyPriority::Default,
            Some("k")
        )));
    }
}
