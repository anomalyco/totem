//! Per-Thing liveness tracking: `last_seen`, missed intervals and `online` / `stale` /
//! `offline` classification.
//!
//! The tracker is pure in-memory state owned by the adapter (RULES.md rule 6: the core stores
//! nothing). It is bounded by [`LivenessPolicy::max_tracked`] and fully deterministic: subjects
//! are held in a [`BTreeMap`] keyed by subject path, and every returned vector is sorted by
//! subject path, so no hash iteration order can ever leak into an emitted fact or a bundle.
//!
//! Two evaluation entry points exist, and they answer different questions:
//!
//! - [`LivenessTracker::evaluate`] reports what changed relative to the state stored by
//!   [`LivenessTracker::observe`]. Because `observe` already persists the freshly classified
//!   state, a subject that has just received a fact is *not* reported by `evaluate`.
//! - [`LivenessTracker::take_transitions`] is publication-aware: it reports what changed relative
//!   to the state this method last returned for each subject. A subject it has never returned
//!   counts as changed, so the first evaluation of a newly observed subject and every recovery
//!   back to [`HealthState::Online`] are reported exactly once. This is the entry point a
//!   publisher uses to honour the crate's promise that a health fact accompanies every state
//!   change.
//!
//! Eviction is observable: [`LivenessTracker::evicted_total`] counts every subject dropped to stay
//! within [`LivenessPolicy::max_tracked`], so a publisher can announce a silent removal instead of
//! letting a subject disappear from the health facts with no trace.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{DiagnosticsError, DiagnosticsResult};

/// Largest number of subjects a [`LivenessPolicy`] is allowed to track.
const MAX_TRACKED_SUBJECTS: usize = 65_536;

/// Liveness state of an observed Thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    /// Seen recently enough to be considered live.
    Online,
    /// Not seen for at least `stale_after_ms`.
    Stale,
    /// Not seen for at least `offline_after_ms`.
    Offline,
}

/// Thresholds and bounds for [`LivenessTracker`].
///
/// Elapsed time is `max(0, now - last_seen)` computed with saturating arithmetic, then:
///
/// - `elapsed_ms >= offline_after_ms` ⇒ [`HealthState::Offline`]
/// - `elapsed_ms >= stale_after_ms` ⇒ [`HealthState::Stale`]
/// - otherwise ⇒ [`HealthState::Online`]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivenessPolicy {
    /// Milliseconds without a fact before a subject is `stale`. Must be `>= 1`.
    pub stale_after_ms: u64,
    /// Milliseconds without a fact before a subject is `offline`. Must be `> stale_after_ms`.
    pub offline_after_ms: u64,
    /// Expected reporting interval, used to count missed intervals. `None` falls back to
    /// `stale_after_ms`.
    pub expected_interval_ms: Option<u64>,
    /// Maximum number of tracked subjects. Must be in `1..=65_536`.
    pub max_tracked: usize,
}

impl Default for LivenessPolicy {
    /// Production defaults: stale after 5 minutes, offline after 30 minutes, no explicit
    /// expected interval, at most 4096 tracked subjects.
    fn default() -> Self {
        Self {
            stale_after_ms: 5 * 60 * 1_000,
            offline_after_ms: 30 * 60 * 1_000,
            expected_interval_ms: None,
            max_tracked: 4_096,
        }
    }
}

impl LivenessPolicy {
    /// Validates the policy.
    ///
    /// Returns [`crate::error::DiagnosticsError::InvalidConfig`] unless `stale_after_ms >= 1`,
    /// `offline_after_ms > stale_after_ms`, `expected_interval_ms` is `None` or `>= 1`, and
    /// `max_tracked` is in `1..=65_536`.
    pub fn validate(&self) -> DiagnosticsResult<()> {
        if self.stale_after_ms < 1 {
            return Err(DiagnosticsError::InvalidConfig(
                "stale_after_ms must be at least 1".to_string(),
            ));
        }
        if self.offline_after_ms <= self.stale_after_ms {
            return Err(DiagnosticsError::InvalidConfig(
                "offline_after_ms must be greater than stale_after_ms".to_string(),
            ));
        }
        if let Some(interval) = self.expected_interval_ms {
            if interval < 1 {
                return Err(DiagnosticsError::InvalidConfig(
                    "expected_interval_ms must be at least 1 when set".to_string(),
                ));
            }
        }
        if self.max_tracked == 0 || self.max_tracked > MAX_TRACKED_SUBJECTS {
            return Err(DiagnosticsError::InvalidConfig(format!(
                "max_tracked must be within 1..={MAX_TRACKED_SUBJECTS}"
            )));
        }
        Ok(())
    }

    /// A short, deterministic policy for tests: stale after 50 ms, offline after 150 ms,
    /// expected interval 25 ms, at most 64 tracked subjects.
    pub fn for_tests() -> Self {
        Self {
            stale_after_ms: 50,
            offline_after_ms: 150,
            expected_interval_ms: Some(25),
            max_tracked: 64,
        }
    }
}

/// Liveness record for one observed subject Thing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectHealth {
    /// Path of the observed subject Thing.
    pub subject_path: String,
    /// Thing id of the observed subject Thing, as of the most recent observation.
    ///
    /// It follows the observed facts: when a hardware replacement mints a new Thing id at the same
    /// path, the next observation reports the new id.
    pub subject_thing_id: String,
    /// State as of the last evaluation.
    pub state: HealthState,
    /// Timestamp of the last observed fact. Monotonic: it never moves backwards.
    pub last_seen: DateTime<Utc>,
    /// Whole expected intervals missed since `last_seen`, saturating at `u32::MAX`.
    pub missed_intervals: u32,
    /// Facts observed for this subject since tracking began (saturating).
    pub observed_events: u64,
    /// Schema name of the last observed fact, when any has been observed.
    pub last_schema: Option<String>,
}

/// Bounded, deterministic liveness tracker keyed by subject path.
pub struct LivenessTracker {
    /// Validated policy applied to every evaluation.
    policy: LivenessPolicy,
    /// Tracked subjects, keyed by subject path (ordered, never hash-iterated).
    subjects: BTreeMap<String, SubjectHealth>,
    /// State most recently returned by [`LivenessTracker::take_transitions`], keyed by subject
    /// path (ordered, never hash-iterated). Never holds more entries than `subjects`.
    published: BTreeMap<String, HealthState>,
    /// Subjects dropped by [`LivenessTracker::make_room`] since the tracker was created
    /// (saturating). Read through [`LivenessTracker::evicted_total`].
    evicted_total: u64,
}

/// Milliseconds elapsed from `from` to `to`, clamped to `0` when `to` precedes `from`.
///
/// `DateTime::signed_duration_since` yields a `chrono::TimeDelta`, whose range is
/// `±i64::MAX` milliseconds, so `num_milliseconds` cannot overflow for any pair of in-range
/// timestamps. The conversion to `u64` is checked anyway, so no input can panic.
fn elapsed_ms(from: DateTime<Utc>, to: DateTime<Utc>) -> u64 {
    let millis = to.signed_duration_since(from).num_milliseconds();
    if millis <= 0 {
        return 0;
    }
    u64::try_from(millis).unwrap_or(u64::MAX)
}

/// Classifies `last_seen` at `now` under `policy`, returning the state and the number of whole
/// expected intervals missed since `last_seen`.
///
/// Every division is by a value clamped to at least 1, and the missed count saturates at
/// `u32::MAX`, so absurd thresholds or timestamps cannot overflow or panic.
fn classify(
    policy: &LivenessPolicy,
    last_seen: DateTime<Utc>,
    now: DateTime<Utc>,
) -> (HealthState, u32) {
    let elapsed = elapsed_ms(last_seen, now);
    let interval = policy
        .expected_interval_ms
        .unwrap_or(policy.stale_after_ms)
        .max(1);
    let missed = u32::try_from(elapsed / interval).unwrap_or(u32::MAX);
    let state = if elapsed >= policy.offline_after_ms {
        HealthState::Offline
    } else if elapsed >= policy.stale_after_ms {
        HealthState::Stale
    } else {
        HealthState::Online
    };
    (state, missed)
}

impl LivenessTracker {
    /// Creates a tracker after validating `policy`.
    ///
    /// Returns [`crate::error::DiagnosticsError::InvalidConfig`] when the policy is unusable.
    pub fn new(policy: LivenessPolicy) -> DiagnosticsResult<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            subjects: BTreeMap::new(),
            published: BTreeMap::new(),
            evicted_total: 0,
        })
    }

    /// Returns the policy this tracker was created with.
    pub fn policy(&self) -> &LivenessPolicy {
        &self.policy
    }

    /// Records one observed fact for `subject_path` and returns the updated record.
    ///
    /// `last_seen` is monotonic: it becomes `max(previous last_seen, at)` and never moves
    /// backwards. `observed_events` uses `saturating_add(1)`, `last_schema` is replaced with
    /// `schema`, `subject_thing_id` is replaced with `thing_id` on every call, and `state` plus
    /// `missed_intervals` are recomputed at `at`.
    ///
    /// `subject_thing_id` follows the observed facts rather than the first observation: a hardware
    /// replacement that mints a new Thing id at the same path is reported from the next fact on,
    /// instead of the old id being reported forever.
    ///
    /// If tracking a new subject would exceed [`LivenessPolicy::max_tracked`], the subject with
    /// the oldest `last_seen` is evicted first; ties are broken by the lexicographically
    /// greatest `subject_path`. The eviction is deterministic and never panics, and every evicted
    /// subject is counted by [`LivenessTracker::evicted_total`].
    pub fn observe(
        &mut self,
        subject_path: &str,
        thing_id: &str,
        schema: &str,
        at: DateTime<Utc>,
    ) -> SubjectHealth {
        if !self.subjects.contains_key(subject_path) {
            self.make_room();
        }
        let policy = &self.policy;
        let health = self
            .subjects
            .entry(subject_path.to_string())
            .or_insert_with(|| SubjectHealth {
                subject_path: subject_path.to_string(),
                subject_thing_id: thing_id.to_string(),
                state: HealthState::Online,
                last_seen: at,
                missed_intervals: 0,
                observed_events: 0,
                last_schema: None,
            });
        // Follow the observed Thing id on every call, so a replacement at the same path is
        // reported as soon as it emits.
        health.subject_thing_id = thing_id.to_string();
        if at > health.last_seen {
            health.last_seen = at;
        }
        health.observed_events = health.observed_events.saturating_add(1);
        health.last_schema = Some(schema.to_string());
        let (state, missed) = classify(policy, health.last_seen, at);
        health.state = state;
        health.missed_intervals = missed;
        health.clone()
    }

    /// Recomputes every subject at `now` and returns only the ones whose [`HealthState`]
    /// changed, sorted by `subject_path`.
    ///
    /// "Changed" is measured against the state stored by [`LivenessTracker::observe`], which
    /// already persists the freshly classified state, so a subject that has just received a fact
    /// is stored as [`HealthState::Online`] and is not reported here. A publisher that must
    /// announce every observable transition - including the initial `online` fact for a newly
    /// observed subject and the `online` fact after a recovery - uses
    /// [`LivenessTracker::take_transitions`] instead.
    pub fn evaluate(&mut self, now: DateTime<Utc>) -> Vec<SubjectHealth> {
        let policy = &self.policy;
        let mut changed = Vec::new();
        // `values_mut` walks the `BTreeMap` in ascending key order, so `changed` is already
        // sorted by `subject_path`.
        for health in self.subjects.values_mut() {
            let (state, missed) = classify(policy, health.last_seen, now);
            let state_changed = state != health.state;
            health.state = state;
            health.missed_intervals = missed;
            if state_changed {
                changed.push(health.clone());
            }
        }
        changed
    }

    /// Publication-aware evaluation: classifies every subject at `now`, updates the stored
    /// `state` and `missed_intervals`, and returns every subject whose current [`HealthState`]
    /// differs from the state this method last returned for it, sorted by `subject_path`.
    ///
    /// The returned states are recorded as published, so each transition is reported exactly
    /// once. A subject this method has never returned counts as changed: a newly observed
    /// subject is therefore published on its first evaluation (its initial `online` fact), and a
    /// subject that recovers from [`HealthState::Stale`] or [`HealthState::Offline`] is published
    /// again when it returns to [`HealthState::Online`] - neither of which
    /// [`LivenessTracker::evaluate`] can report, because [`LivenessTracker::observe`] has already
    /// overwritten the stored state by then.
    ///
    /// The publication bookkeeping never grows beyond the tracked subject set: an entry is
    /// dropped when its subject is evicted by [`LivenessPolicy::max_tracked`] or removed by
    /// [`LivenessTracker::forget`], and any entry without a tracked subject is pruned on entry.
    /// The result is deterministic (ascending `subject_path`), never panics and uses saturating
    /// arithmetic.
    pub fn take_transitions(&mut self, now: DateTime<Utc>) -> Vec<SubjectHealth> {
        {
            // Bound the bookkeeping to the tracked subject set, whatever happened before.
            let subjects = &self.subjects;
            self.published
                .retain(|path, _| subjects.contains_key(path));
        }
        let policy = &self.policy;
        let published = &mut self.published;
        let mut changed = Vec::new();
        // `values_mut` walks the `BTreeMap` in ascending key order, so `changed` is already
        // sorted by `subject_path`.
        for health in self.subjects.values_mut() {
            let (state, missed) = classify(policy, health.last_seen, now);
            health.state = state;
            health.missed_intervals = missed;
            if published.get(&health.subject_path) == Some(&state) {
                continue;
            }
            published.insert(health.subject_path.clone(), state);
            changed.push(health.clone());
        }
        changed
    }

    /// Returns every tracked subject, sorted by `subject_path`.
    pub fn snapshot(&self) -> Vec<SubjectHealth> {
        self.subjects.values().cloned().collect()
    }

    /// Returns `(online, stale, offline)` counts across all tracked subjects.
    pub fn counts(&self) -> (usize, usize, usize) {
        let mut counts = (0usize, 0usize, 0usize);
        for health in self.subjects.values() {
            match health.state {
                HealthState::Online => counts.0 = counts.0.saturating_add(1),
                HealthState::Stale => counts.1 = counts.1.saturating_add(1),
                HealthState::Offline => counts.2 = counts.2.saturating_add(1),
            }
        }
        counts
    }

    /// Number of tracked subjects.
    pub fn len(&self) -> usize {
        self.subjects.len()
    }

    /// `true` when no subject is tracked.
    pub fn is_empty(&self) -> bool {
        self.subjects.is_empty()
    }

    /// Number of subjects this tracker has evicted to stay within
    /// [`LivenessPolicy::max_tracked`], since it was created.
    ///
    /// The counter is saturating and only ever grows, so a publisher can expose it as a
    /// monotone fact: an eviction silently drops a subject's liveness row, and without this
    /// counter nothing would say so (RULES.md rule 4). It is not reset by
    /// [`LivenessTracker::forget`], which is not an eviction.
    pub fn evicted_total(&self) -> u64 {
        self.evicted_total
    }

    /// Stops tracking `subject_path`, returning `true` when it was tracked.
    ///
    /// Any publication state recorded by [`LivenessTracker::take_transitions`] for the subject is
    /// dropped with it, so re-observing the subject later publishes its first state again.
    pub fn forget(&mut self, subject_path: &str) -> bool {
        self.published.remove(subject_path);
        self.subjects.remove(subject_path).is_some()
    }

    /// Returns the current state of `subject_path`, or `None` when it is not tracked.
    pub fn state_for(&self, subject_path: &str) -> Option<HealthState> {
        self.subjects.get(subject_path).map(|health| health.state)
    }

    /// Returns the worst state across all tracked subjects.
    ///
    /// [`HealthState::Offline`] outranks [`HealthState::Stale`], which outranks
    /// [`HealthState::Online`]. An empty tracker reports [`HealthState::Online`].
    pub fn worst_state(&self) -> HealthState {
        // `HealthState` derives `Ord` in declaration order (Online < Stale < Offline), so the
        // maximum is the worst state.
        self.subjects
            .values()
            .map(|health| health.state)
            .max()
            .unwrap_or(HealthState::Online)
    }

    /// Evicts subjects until one more can be tracked without exceeding `max_tracked`.
    ///
    /// The victim is the subject with the oldest `last_seen`; ties are broken by the
    /// lexicographically greatest `subject_path`. Because the map is walked in ascending key
    /// order, a candidate replaces the incumbent when its `last_seen` is less than **or equal
    /// to** the incumbent's, which is exactly that rule. The victim's publication state is
    /// dropped with it, so the bookkeeping never outlives the tracked subject set. Every eviction
    /// is counted by [`LivenessTracker::evicted_total`].
    fn make_room(&mut self) {
        while !self.subjects.is_empty() && self.subjects.len() >= self.policy.max_tracked {
            let Some(victim) = self.eviction_victim() else {
                break;
            };
            self.subjects.remove(&victim);
            self.published.remove(&victim);
            self.evicted_total = self.evicted_total.saturating_add(1);
        }
    }

    /// Path of the subject that [`LivenessTracker::make_room`] would evict, if any.
    fn eviction_victim(&self) -> Option<String> {
        let mut victim: Option<(&str, DateTime<Utc>)> = None;
        for (path, health) in &self.subjects {
            let replace = match victim {
                None => true,
                Some((_, seen)) => health.last_seen <= seen,
            };
            if replace {
                victim = Some((path.as_str(), health.last_seen));
            }
        }
        victim.map(|(path, _)| path.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a timestamp `ms` milliseconds after the Unix epoch.
    fn at(ms: i64) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(ms).unwrap_or(DateTime::<Utc>::MIN_UTC)
    }

    fn tracker(policy: LivenessPolicy) -> LivenessTracker {
        LivenessTracker::new(policy).unwrap_or_else(|_| panic!("test policy must validate"))
    }

    #[test]
    fn default_policy_is_valid_and_documented() {
        let policy = LivenessPolicy::default();
        assert_eq!(policy.stale_after_ms, 300_000);
        assert_eq!(policy.offline_after_ms, 1_800_000);
        assert_eq!(policy.expected_interval_ms, None);
        assert_eq!(policy.max_tracked, 4_096);
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn for_tests_policy_is_valid_and_documented() {
        let policy = LivenessPolicy::for_tests();
        assert_eq!(policy.stale_after_ms, 50);
        assert_eq!(policy.offline_after_ms, 150);
        assert_eq!(policy.expected_interval_ms, Some(25));
        assert_eq!(policy.max_tracked, 64);
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn validate_rejects_unusable_policies() {
        let base = LivenessPolicy::default();

        let mut p = base.clone();
        p.stale_after_ms = 0;
        assert!(matches!(
            p.validate(),
            Err(DiagnosticsError::InvalidConfig(_))
        ));

        let mut p = base.clone();
        p.offline_after_ms = p.stale_after_ms;
        assert!(matches!(
            p.validate(),
            Err(DiagnosticsError::InvalidConfig(_))
        ));

        let mut p = base.clone();
        p.expected_interval_ms = Some(0);
        assert!(matches!(
            p.validate(),
            Err(DiagnosticsError::InvalidConfig(_))
        ));

        let mut p = base.clone();
        p.max_tracked = 0;
        assert!(matches!(
            p.validate(),
            Err(DiagnosticsError::InvalidConfig(_))
        ));

        let mut p = base.clone();
        p.max_tracked = 65_537;
        assert!(matches!(
            p.validate(),
            Err(DiagnosticsError::InvalidConfig(_))
        ));

        assert!(LivenessTracker::new(p).is_err());
    }

    #[test]
    fn validate_accepts_the_max_tracked_boundary() {
        let upper = LivenessPolicy {
            max_tracked: 65_536,
            ..LivenessPolicy::default()
        };
        assert!(upper.validate().is_ok());
        let lower = LivenessPolicy {
            max_tracked: 1,
            ..LivenessPolicy::default()
        };
        assert!(lower.validate().is_ok());
    }

    #[test]
    fn observe_creates_an_online_record() {
        let mut t = tracker(LivenessPolicy::for_tests());
        let health = t.observe("/test/thing-a", "thing-a-id", "sensor.reading@1", at(1_000));
        assert_eq!(health.subject_path, "/test/thing-a");
        assert_eq!(health.subject_thing_id, "thing-a-id");
        assert_eq!(health.state, HealthState::Online);
        assert_eq!(health.last_seen, at(1_000));
        assert_eq!(health.missed_intervals, 0);
        assert_eq!(health.observed_events, 1);
        assert_eq!(health.last_schema.as_deref(), Some("sensor.reading@1"));
        assert_eq!(t.len(), 1);
        assert!(!t.is_empty());
        assert_eq!(t.state_for("/test/thing-a"), Some(HealthState::Online));
        assert_eq!(t.state_for("/test/thing-b"), None);
    }

    #[test]
    fn last_seen_is_monotonic_and_counts_saturate() {
        let mut t = tracker(LivenessPolicy::for_tests());
        t.observe("/test/thing-a", "thing-a-id", "sensor.reading@1", at(2_000));
        // A fact with an older timestamp must not move `last_seen` backwards.
        let health = t.observe("/test/thing-a", "thing-a-id", "sensor.other@1", at(1_000));
        assert_eq!(health.last_seen, at(2_000));
        assert_eq!(health.observed_events, 2);
        assert_eq!(health.last_schema.as_deref(), Some("sensor.other@1"));
        assert_eq!(health.state, HealthState::Online);
        assert_eq!(health.missed_intervals, 0);

        let health = t.observe("/test/thing-a", "thing-a-id", "sensor.other@1", at(2_000));
        assert_eq!(health.observed_events, 3);
        assert_eq!(t.len(), 1);

        // Saturating counter: at the ceiling it must stay at the ceiling, never wrap.
        if let Some(stored) = t.subjects.get_mut("/test/thing-a") {
            stored.observed_events = u64::MAX;
        }
        let health = t.observe("/test/thing-a", "thing-a-id", "sensor.other@1", at(2_000));
        assert_eq!(health.observed_events, u64::MAX);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn thresholds_are_inclusive() {
        let mut t = tracker(LivenessPolicy::for_tests());
        t.observe("/test/thing-a", "thing-a-id", "sensor.reading@1", at(0));

        // 49 ms elapsed: still online, one whole 25 ms interval missed.
        let changed = t.evaluate(at(49));
        assert!(changed.is_empty());
        assert_eq!(t.state_for("/test/thing-a"), Some(HealthState::Online));
        assert_eq!(t.snapshot()[0].missed_intervals, 1);

        // Exactly `stale_after_ms`.
        let changed = t.evaluate(at(50));
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].state, HealthState::Stale);
        assert_eq!(changed[0].missed_intervals, 2);

        // Same state again: nothing is reported.
        assert!(t.evaluate(at(60)).is_empty());

        // Exactly `offline_after_ms`.
        let changed = t.evaluate(at(150));
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].state, HealthState::Offline);
        assert_eq!(changed[0].missed_intervals, 6);
    }

    #[test]
    fn evaluate_returns_changed_subjects_sorted_by_path() {
        let mut t = tracker(LivenessPolicy::for_tests());
        t.observe("/test/thing-c", "c", "sensor.reading@1", at(0));
        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        t.observe("/test/thing-b", "b", "sensor.reading@1", at(0));

        let changed = t.evaluate(at(200));
        let paths: Vec<&str> = changed.iter().map(|h| h.subject_path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["/test/thing-a", "/test/thing-b", "/test/thing-c"]
        );
        assert!(changed.iter().all(|h| h.state == HealthState::Offline));

        let snapshot_paths: Vec<String> =
            t.snapshot().into_iter().map(|h| h.subject_path).collect();
        assert_eq!(
            snapshot_paths,
            vec![
                "/test/thing-a".to_string(),
                "/test/thing-b".to_string(),
                "/test/thing-c".to_string()
            ]
        );
        assert_eq!(t.counts(), (0, 0, 3));
        assert_eq!(t.worst_state(), HealthState::Offline);
    }

    #[test]
    fn counts_and_worst_state_track_each_state() {
        let mut t = tracker(LivenessPolicy::for_tests());
        assert!(t.is_empty());
        assert_eq!(t.counts(), (0, 0, 0));
        assert_eq!(t.worst_state(), HealthState::Online);

        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        t.observe("/test/thing-b", "b", "sensor.reading@1", at(0));
        t.observe("/test/thing-c", "c", "sensor.reading@1", at(0));
        t.evaluate(at(0));
        assert_eq!(t.counts(), (3, 0, 0));
        assert_eq!(t.worst_state(), HealthState::Online);

        t.evaluate(at(50));
        assert_eq!(t.counts(), (0, 3, 0));
        assert_eq!(t.worst_state(), HealthState::Stale);

        t.observe("/test/thing-a", "a", "sensor.reading@1", at(60));
        assert_eq!(t.counts(), (1, 2, 0));
        assert_eq!(t.worst_state(), HealthState::Stale);
        assert_eq!(t.state_for("/test/thing-a"), Some(HealthState::Online));

        t.evaluate(at(300));
        assert_eq!(t.counts(), (0, 0, 3));
    }

    #[test]
    fn forget_removes_a_subject_once() {
        let mut t = tracker(LivenessPolicy::for_tests());
        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        assert!(t.forget("/test/thing-a"));
        assert!(!t.forget("/test/thing-a"));
        assert!(t.is_empty());
        assert_eq!(t.state_for("/test/thing-a"), None);
    }

    #[test]
    fn observe_follows_the_thing_id_on_every_call() {
        let mut t = tracker(LivenessPolicy::for_tests());
        let first = t.observe("/test/thing-a", "thing-a-id", "sensor.reading@1", at(0));
        assert_eq!(first.subject_thing_id, "thing-a-id");

        // A hardware replacement mints a new Thing id at the same path: the next observation must
        // report it instead of the old id forever.
        let replaced = t.observe("/test/thing-a", "thing-a-id-2", "sensor.reading@1", at(10));
        assert_eq!(replaced.subject_thing_id, "thing-a-id-2");
        assert_eq!(replaced.observed_events, 2);
        assert_eq!(t.len(), 1, "a replacement must not create a second subject");
        assert_eq!(t.snapshot()[0].subject_thing_id, "thing-a-id-2");

        // The published rows carry the new id too.
        let transitions = t.take_transitions(at(10));
        assert_eq!(transitions.len(), 1);
        assert_eq!(transitions[0].subject_thing_id, "thing-a-id-2");
    }

    #[test]
    fn eviction_drops_the_oldest_last_seen() {
        let mut policy = LivenessPolicy::for_tests();
        policy.max_tracked = 2;
        let mut t = tracker(policy);

        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        t.observe("/test/thing-b", "b", "sensor.reading@1", at(10));
        t.observe("/test/thing-c", "c", "sensor.reading@1", at(20));

        assert_eq!(t.len(), 2);
        assert_eq!(t.state_for("/test/thing-a"), None);
        assert_eq!(t.state_for("/test/thing-b"), Some(HealthState::Online));
        assert_eq!(t.state_for("/test/thing-c"), Some(HealthState::Online));
    }

    #[test]
    fn evicted_total_counts_every_eviction_and_never_decreases() {
        let mut policy = LivenessPolicy::for_tests();
        policy.max_tracked = 2;
        let mut t = tracker(policy);
        assert_eq!(t.evicted_total(), 0);

        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        t.observe("/test/thing-b", "b", "sensor.reading@1", at(10));
        assert_eq!(t.evicted_total(), 0, "filling the tracker evicts nothing");

        t.observe("/test/thing-c", "c", "sensor.reading@1", at(20));
        assert_eq!(t.evicted_total(), 1);

        // Re-observing a tracked subject never evicts anything.
        t.observe("/test/thing-b", "b", "sensor.reading@1", at(30));
        assert_eq!(t.evicted_total(), 1);

        // A subject that was forgotten is not an eviction either.
        assert!(t.forget("/test/thing-c"));
        assert_eq!(t.evicted_total(), 1);

        t.observe("/test/thing-d", "d", "sensor.reading@1", at(40));
        assert_eq!(t.evicted_total(), 1, "a forgotten subject leaves room without eviction");

        t.observe("/test/thing-e", "e", "sensor.reading@1", at(50));
        assert_eq!(t.evicted_total(), 2);
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn evicted_total_saturates_instead_of_wrapping() {
        let mut policy = LivenessPolicy::for_tests();
        policy.max_tracked = 1;
        let mut t = tracker(policy);
        t.evicted_total = u64::MAX;
        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        t.observe("/test/thing-b", "b", "sensor.reading@1", at(10));
        assert_eq!(t.evicted_total(), u64::MAX);
    }

    #[test]
    fn eviction_tie_breaks_on_greatest_path() {
        let mut policy = LivenessPolicy::for_tests();
        policy.max_tracked = 2;
        let mut t = tracker(policy);

        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        t.observe("/test/thing-b", "b", "sensor.reading@1", at(0));
        t.observe("/test/thing-c", "c", "sensor.reading@1", at(5));

        assert_eq!(t.len(), 2);
        assert_eq!(t.state_for("/test/thing-a"), Some(HealthState::Online));
        assert_eq!(t.state_for("/test/thing-b"), None);
        assert_eq!(t.state_for("/test/thing-c"), Some(HealthState::Online));
    }

    #[test]
    fn observing_an_existing_subject_never_evicts() {
        let mut policy = LivenessPolicy::for_tests();
        policy.max_tracked = 1;
        let mut t = tracker(policy);

        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        t.observe("/test/thing-a", "a", "sensor.reading@1", at(10));
        assert_eq!(t.len(), 1);
        assert_eq!(t.snapshot()[0].observed_events, 2);
        assert_eq!(t.snapshot()[0].last_seen, at(10));
    }

    #[test]
    fn absurd_timestamps_and_durations_never_panic() {
        let mut policy = LivenessPolicy::for_tests();
        policy.stale_after_ms = 1;
        policy.offline_after_ms = 2;
        policy.expected_interval_ms = Some(1);
        let mut t = tracker(policy);

        t.observe(
            "/test/thing-a",
            "a",
            "sensor.reading@1",
            DateTime::<Utc>::MIN_UTC,
        );
        // The widest possible span: missed intervals must saturate, not wrap.
        let changed = t.evaluate(DateTime::<Utc>::MAX_UTC);
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].state, HealthState::Offline);
        assert_eq!(changed[0].missed_intervals, u32::MAX);

        // Clock running backwards must be treated as zero elapsed time.
        let mut back = tracker(LivenessPolicy::for_tests());
        back.observe(
            "/test/thing-a",
            "a",
            "sensor.reading@1",
            DateTime::<Utc>::MAX_UTC,
        );
        assert!(back.evaluate(DateTime::<Utc>::MIN_UTC).is_empty());
        assert_eq!(back.state_for("/test/thing-a"), Some(HealthState::Online));
        assert_eq!(back.snapshot()[0].missed_intervals, 0);
    }

    #[test]
    fn maximum_thresholds_keep_a_subject_online() {
        let policy = LivenessPolicy {
            stale_after_ms: u64::MAX - 1,
            offline_after_ms: u64::MAX,
            expected_interval_ms: Some(u64::MAX),
            max_tracked: 1,
        };
        let mut t = tracker(policy);
        t.observe(
            "/test/thing-a",
            "a",
            "sensor.reading@1",
            DateTime::<Utc>::MIN_UTC,
        );
        assert!(t.evaluate(DateTime::<Utc>::MAX_UTC).is_empty());
        assert_eq!(t.state_for("/test/thing-a"), Some(HealthState::Online));
        assert_eq!(t.snapshot()[0].missed_intervals, 0);
    }

    #[test]
    fn expected_interval_falls_back_to_stale_after() {
        let policy = LivenessPolicy {
            stale_after_ms: 100,
            offline_after_ms: 1_000,
            expected_interval_ms: None,
            max_tracked: 4,
        };
        let mut t = tracker(policy);
        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        t.evaluate(at(250));
        assert_eq!(t.snapshot()[0].missed_intervals, 2);
        assert_eq!(t.state_for("/test/thing-a"), Some(HealthState::Stale));
    }

    #[test]
    fn policy_accessor_returns_the_validated_policy() {
        let t = tracker(LivenessPolicy::for_tests());
        assert_eq!(t.policy(), &LivenessPolicy::for_tests());
    }

    /// States of a returned transition vector, in order.
    fn states(health: &[SubjectHealth]) -> Vec<HealthState> {
        health.iter().map(|row| row.state).collect()
    }

    /// Paths of a returned transition vector, in order.
    fn paths(health: &[SubjectHealth]) -> Vec<&str> {
        health.iter().map(|row| row.subject_path.as_str()).collect()
    }

    #[test]
    fn take_transitions_publishes_a_new_subject_once() {
        let mut t = tracker(LivenessPolicy::for_tests());
        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));

        // Never published before: the initial `online` state is reported, even though `observe`
        // already stored it.
        let first = t.take_transitions(at(10));
        assert_eq!(paths(&first), vec!["/test/thing-a"]);
        assert_eq!(states(&first), vec![HealthState::Online]);
        assert_eq!(first[0].missed_intervals, 0);
        assert_eq!(first[0].observed_events, 1);
        assert_eq!(first[0].last_schema.as_deref(), Some("sensor.reading@1"));

        // Nothing changed: nothing is published again.
        assert!(t.take_transitions(at(20)).is_empty());
        assert!(t.take_transitions(at(30)).is_empty());
    }

    #[test]
    fn take_transitions_publishes_a_reobserved_subject_only_once() {
        let mut t = tracker(LivenessPolicy::for_tests());
        let mut published = 0usize;
        for step in 0..40i64 {
            t.observe("/test/thing-a", "a", "sensor.reading@1", at(step * 10));
            published = published.saturating_add(t.take_transitions(at(step * 10)).len());
        }
        assert_eq!(
            published, 1,
            "a subject re-observed without a state change must be published once"
        );
        assert_eq!(t.state_for("/test/thing-a"), Some(HealthState::Online));
        assert_eq!(t.published.len(), 1);
    }

    #[test]
    fn take_transitions_publishes_every_transition_of_a_recovery_exactly_once() {
        let mut t = tracker(LivenessPolicy::for_tests());
        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        assert_eq!(states(&t.take_transitions(at(0))), vec![HealthState::Online]);

        let stale = t.take_transitions(at(50));
        assert_eq!(paths(&stale), vec!["/test/thing-a"]);
        assert_eq!(states(&stale), vec![HealthState::Stale]);
        assert!(t.take_transitions(at(60)).is_empty());

        let offline = t.take_transitions(at(150));
        assert_eq!(states(&offline), vec![HealthState::Offline]);
        assert!(t.take_transitions(at(200)).is_empty());

        // `observe` stores the recovered state immediately, so `evaluate` can no longer see the
        // change; `take_transitions` still reports it because it compares against what it last
        // published.
        t.observe("/test/thing-a", "a", "sensor.reading@1", at(210));
        assert_eq!(t.state_for("/test/thing-a"), Some(HealthState::Online));
        assert!(t.evaluate(at(210)).is_empty());

        let recovered = t.take_transitions(at(210));
        assert_eq!(paths(&recovered), vec!["/test/thing-a"]);
        assert_eq!(states(&recovered), vec![HealthState::Online]);
        assert_eq!(recovered[0].last_seen, at(210));
        assert_eq!(recovered[0].missed_intervals, 0);
        assert_eq!(recovered[0].observed_events, 2);

        // And only once.
        assert!(t.take_transitions(at(220)).is_empty());
    }

    #[test]
    fn take_transitions_returns_subjects_sorted_by_path() {
        let mut t = tracker(LivenessPolicy::for_tests());
        t.observe("/test/thing-c", "c", "sensor.reading@1", at(0));
        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        t.observe("/test/thing-b", "b", "sensor.reading@1", at(0));

        let expected = vec!["/test/thing-a", "/test/thing-b", "/test/thing-c"];
        assert_eq!(paths(&t.take_transitions(at(0))), expected);
        assert!(t.take_transitions(at(10)).is_empty());

        let degraded = t.take_transitions(at(200));
        assert_eq!(paths(&degraded), expected);
        assert_eq!(
            states(&degraded),
            vec![HealthState::Offline, HealthState::Offline, HealthState::Offline]
        );
        assert!(t.take_transitions(at(300)).is_empty());
    }

    #[test]
    fn take_transitions_drops_publication_state_on_forget() {
        let mut t = tracker(LivenessPolicy::for_tests());
        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        assert_eq!(t.take_transitions(at(0)).len(), 1);
        assert_eq!(t.published.len(), 1);

        assert!(t.forget("/test/thing-a"));
        assert!(
            t.published.is_empty(),
            "forget must drop the publication state with the subject"
        );

        // Observed again after forgetting: published again as a subject never published before.
        t.observe("/test/thing-a", "a", "sensor.reading@1", at(10));
        let again = t.take_transitions(at(10));
        assert_eq!(paths(&again), vec!["/test/thing-a"]);
        assert_eq!(states(&again), vec![HealthState::Online]);
        assert_eq!(t.published.len(), 1);
    }

    #[test]
    fn take_transitions_drops_publication_state_on_eviction() {
        let mut policy = LivenessPolicy::for_tests();
        policy.max_tracked = 1;
        let mut t = tracker(policy);

        t.observe("/test/thing-a", "a", "sensor.reading@1", at(0));
        assert_eq!(t.take_transitions(at(0)).len(), 1);
        assert_eq!(t.published.len(), 1);

        // Observing a second subject evicts the first, and its publication state with it.
        t.observe("/test/thing-b", "b", "sensor.reading@1", at(10));
        assert_eq!(t.len(), 1);
        assert!(
            t.published.is_empty(),
            "eviction must drop the publication state of the evicted subject"
        );

        let published = t.take_transitions(at(10));
        assert_eq!(paths(&published), vec!["/test/thing-b"]);
        assert_eq!(states(&published), vec![HealthState::Online]);
        assert_eq!(t.published.len(), 1);
        assert!(t.published.len() <= t.len());

        // Evicting `thing-b` and re-observing `thing-a` publishes `thing-a` again.
        t.observe("/test/thing-a", "a", "sensor.reading@1", at(20));
        assert!(t.published.is_empty());
        let again = t.take_transitions(at(20));
        assert_eq!(paths(&again), vec!["/test/thing-a"]);
        assert_eq!(states(&again), vec![HealthState::Online]);
        assert!(t.published.len() <= t.len());
    }

    #[test]
    fn take_transitions_never_panics_on_absurd_timestamps() {
        let mut policy = LivenessPolicy::for_tests();
        policy.stale_after_ms = 1;
        policy.offline_after_ms = 2;
        policy.expected_interval_ms = Some(1);
        let mut t = tracker(policy);

        t.observe(
            "/test/thing-a",
            "a",
            "sensor.reading@1",
            DateTime::<Utc>::MIN_UTC,
        );
        let first = t.take_transitions(DateTime::<Utc>::MAX_UTC);
        assert_eq!(states(&first), vec![HealthState::Offline]);
        assert_eq!(first[0].missed_intervals, u32::MAX);
        assert!(t.take_transitions(DateTime::<Utc>::MAX_UTC).is_empty());

        // A clock running backwards is zero elapsed time, never a panic and never a change.
        t.observe(
            "/test/thing-a",
            "a",
            "sensor.reading@1",
            DateTime::<Utc>::MAX_UTC,
        );
        let back = t.take_transitions(DateTime::<Utc>::MIN_UTC);
        assert_eq!(states(&back), vec![HealthState::Online]);
        assert_eq!(back[0].missed_intervals, 0);
    }

    #[test]
    fn state_serializes_in_snake_case() {
        assert_eq!(
            serde_json::to_string(&HealthState::Online).unwrap_or_default(),
            "\"online\""
        );
        assert_eq!(
            serde_json::to_string(&HealthState::Stale).unwrap_or_default(),
            "\"stale\""
        );
        assert_eq!(
            serde_json::to_string(&HealthState::Offline).unwrap_or_default(),
            "\"offline\""
        );
    }
}
