//! `HealthAuditorReducer`: the pure, deterministic core of the health adapter.
//!
//! Everything in this module is a pure function over `(state, input, now)`. There is no I/O,
//! no clock sampling, no lock, no async and no bus type here: the imperative shell in
//! [`crate::adapter`] supplies observation timestamps and evaluation times and turns the
//! returned [`HealthOutput`] values into Facts. That separation is what makes the battery
//! latch, the stale transitions, the orphan audit and the time-in-state milestones directly
//! testable and reproducible.
//!
//! # Battery model
//!
//! Every observed `battery@1` Fact is combined with operator metadata (type, cell count, last
//! replacement, optional per-device threshold). A reading at or below the applied threshold
//! makes the battery low; a rise above it makes it healthy again. A crossing produces one
//! [`BatteryAlert`]; every change produces a fresh [`BatterySummary`] whose shopping list sums
//! the configured cell count per battery type, so buying cells is a simple group-by. A battery
//! with no metadata is still tracked, labelled `unknown`, and included in the summary so an
//! operator can discover it.
//!
//! `mark_replaced` is the reset-replaced operation: it records the replacement time, clears the
//! low flag and suppresses the latch until the next real reading. If the device is in fact
//! still low, the next reading raises a fresh alert instead of silently staying cleared.
//!
//! # Watchdog model
//!
//! A watched Thing is classified from the number of seconds since its last Fact. A Thing that
//! has never been seen is measured from adapter start, so a misconfigured path surfaces as stale
//! instead of disappearing. Only transitions are emitted: online -> stale and stale -> online.
//!
//! # Audit model
//!
//! Configured Flow targets and Room device lists are compared with the live PathTree snapshot
//! supplied by the shell. The report lists dangling references, live Things claimed by no Room
//! (excluding the configured ignore prefixes) and currently stale watched Things. The report is
//! only returned when its content changes, so the retained audit Fact is not rewritten every
//! evaluation tick with identical data.
//!
//! # Time-in-state model
//!
//! A tracked Thing's current binary/state value becomes a stable state key. A change reports
//! the new state immediately; later evaluations report each configured milestone once per
//! state, so "on for an hour" is observable without polling the tracker.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::config::{
    AuditFlowConfig, AuditRoomConfig, HealthConfig, MAX_BATTERIES, MAX_WATCHED_THINGS,
};
use crate::error::{HealthError, HealthResult};
use crate::schemas::{
    AuditedSourceKind, BatteryAlert, BatteryAlertKind, BatteryShoppingItem, BatterySummary,
    BatterySummaryEntry, DanglingTarget, HealthAudit, HealthStale, HealthTimeInState, StaleState,
};

/// One deterministic output the shell must publish.
#[derive(Debug, Clone, PartialEq)]
pub enum HealthOutput {
    /// A fresh retained battery summary.
    BatterySummary(BatterySummary),
    /// One threshold crossing.
    BatteryAlert(BatteryAlert),
    /// One watchdog transition.
    Stale(HealthStale),
    /// A changed retained audit report.
    Audit(HealthAudit),
    /// One state change or milestone report.
    TimeInState(HealthTimeInState),
}

impl HealthOutput {
    /// Canonical schema name this output must be emitted under.
    pub fn schema_name(&self) -> &'static str {
        match self {
            Self::BatterySummary(_) => "battery.summary@1",
            Self::BatteryAlert(_) => "battery.alert@1",
            Self::Stale(_) => "health.stale@1",
            Self::Audit(_) => "health.audit@1",
            Self::TimeInState(_) => "health.time_in_state@1",
        }
    }
}

#[derive(Debug, Clone)]
struct BatteryEntry {
    name: String,
    battery_type: String,
    quantity: u32,
    configured: bool,
    threshold_percent: f64,
    percent: Option<f64>,
    last_seen: Option<DateTime<Utc>>,
    last_replaced: Option<DateTime<Utc>>,
    low: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchPhase {
    NeverSeen,
    Online,
    Stale,
}

#[derive(Debug, Clone)]
struct WatchEntry {
    name: String,
    stale_after_secs: u64,
    last_seen: Option<DateTime<Utc>>,
    phase: WatchPhase,
}

impl WatchEntry {
    fn silent_secs(&self, now: DateTime<Utc>, started_at: DateTime<Utc>) -> u64 {
        let reference = self.last_seen.unwrap_or(started_at);
        now.signed_duration_since(reference).num_seconds().max(0) as u64
    }
}

#[derive(Debug, Clone)]
struct TrackEntry {
    name: String,
    current: Option<String>,
    since: Option<DateTime<Utc>>,
    milestones_sent: BTreeSet<u64>,
}

/// Pure reducer for batteries, watchdogs, audits and time-in-state.
#[derive(Debug, Clone)]
pub struct HealthAuditorReducer {
    low_battery_percent: f64,
    stale_after_secs: u64,
    milestones: Vec<u64>,
    started_at: DateTime<Utc>,
    batteries: BTreeMap<String, BatteryEntry>,
    watches: BTreeMap<String, WatchEntry>,
    trackers: BTreeMap<String, TrackEntry>,
    flows: Vec<AuditFlowConfig>,
    rooms: Vec<AuditRoomConfig>,
    ignore_prefixes: Vec<String>,
    last_audit_fingerprint: Option<String>,
}

impl HealthAuditorReducer {
    /// Validates `config` and builds the initial reducer state.
    ///
    /// `started_at` is the reference point for configured Things that have never been seen.
    ///
    /// # Errors
    ///
    /// Returns the same validation errors as [`HealthConfig::validate`].
    pub fn new(config: &HealthConfig, started_at: DateTime<Utc>) -> HealthResult<Self> {
        config.validate()?;

        let mut batteries = BTreeMap::new();
        let mut watches = BTreeMap::new();

        for battery in &config.batteries {
            let last_replaced = HealthConfig::parse_last_replaced(battery)?;
            let threshold = battery
                .low_threshold_percent
                .unwrap_or(config.low_battery_percent);
            let stale_after = battery.stale_after_secs.unwrap_or(config.stale_after_secs);
            batteries.insert(
                battery.path.clone(),
                BatteryEntry {
                    name: battery.name.clone(),
                    battery_type: battery.battery_type.clone(),
                    quantity: battery.quantity,
                    configured: true,
                    threshold_percent: threshold,
                    percent: None,
                    last_seen: None,
                    last_replaced,
                    low: false,
                },
            );
            watches.insert(
                battery.path.clone(),
                WatchEntry {
                    name: battery.name.clone(),
                    stale_after_secs: stale_after,
                    last_seen: None,
                    phase: WatchPhase::NeverSeen,
                },
            );
        }

        for watch in &config.watches {
            let stale_after = watch.stale_after_secs.unwrap_or(config.stale_after_secs);
            watches
                .entry(watch.path.clone())
                .and_modify(|entry| {
                    entry.name = watch.name.clone();
                    entry.stale_after_secs = stale_after;
                })
                .or_insert(WatchEntry {
                    name: watch.name.clone(),
                    stale_after_secs: stale_after,
                    last_seen: None,
                    phase: WatchPhase::NeverSeen,
                });
        }

        let mut trackers = BTreeMap::new();
        for tracker in &config.state_trackers {
            trackers.insert(
                tracker.path.clone(),
                TrackEntry {
                    name: tracker.name.clone(),
                    current: None,
                    since: None,
                    milestones_sent: BTreeSet::new(),
                },
            );
        }

        let mut milestones = config.time_in_state_milestones_secs.clone();
        milestones.sort_unstable();
        milestones.dedup();

        // The adapter's own Things are never "unroomed": adding its own prefix keeps an
        // operator-chosen prefix outside `/adapters` from producing self-referential noise.
        let mut ignore_prefixes = config.audit_ignore_prefixes.clone();
        if !ignore_prefixes.iter().any(|p| p == &config.owned_prefix) {
            ignore_prefixes.push(config.owned_prefix.clone());
        }
        ignore_prefixes.sort();
        ignore_prefixes.dedup();

        Ok(Self {
            low_battery_percent: config.low_battery_percent,
            stale_after_secs: config.stale_after_secs,
            milestones,
            started_at,
            batteries,
            watches,
            trackers,
            flows: config.audit_flows.clone(),
            rooms: config.audit_rooms.clone(),
            ignore_prefixes,
            last_audit_fingerprint: None,
        })
    }

    /// Returns the global low-battery threshold.
    pub fn low_battery_percent(&self) -> f64 {
        self.low_battery_percent
    }

    /// Returns the global stale-silence threshold.
    pub fn stale_after_secs(&self) -> u64 {
        self.stale_after_secs
    }

    /// Returns the number of known batteries (configured or auto-discovered).
    pub fn battery_count(&self) -> usize {
        self.batteries.len()
    }

    /// Returns the number of watched Things (explicit plus battery paths).
    pub fn watch_count(&self) -> usize {
        self.watches.len()
    }

    /// Returns the number of configured time-in-state trackers.
    pub fn tracker_count(&self) -> usize {
        self.trackers.len()
    }

    /// Returns whether `path` is watched.
    pub fn is_watched(&self, path: &str) -> bool {
        self.watches.contains_key(path)
    }

    /// Returns whether `path` has a time-in-state tracker.
    pub fn tracks_state(&self, path: &str) -> bool {
        self.trackers.contains_key(path)
    }

    /// Returns whether `path` is a known or observed battery.
    pub fn is_battery(&self, path: &str) -> bool {
        self.batteries.contains_key(path)
    }

    /// Returns every watched path, sorted.
    pub fn watched_paths(&self) -> Vec<&str> {
        self.watches.keys().map(String::as_str).collect()
    }

    /// Returns every battery path, sorted.
    pub fn battery_paths(&self) -> Vec<&str> {
        self.batteries.keys().map(String::as_str).collect()
    }

    /// Builds the current battery summary.
    pub fn summary(&self, now: DateTime<Utc>) -> BatterySummary {
        let mut low_devices = Vec::new();
        let mut unseen = Vec::new();
        let mut shopping: BTreeMap<String, (u32, Vec<String>)> = BTreeMap::new();

        for (path, entry) in &self.batteries {
            if entry.last_seen.is_none() {
                unseen.push(path.clone());
                continue;
            }
            if !entry.low {
                continue;
            }
            low_devices.push(BatterySummaryEntry {
                path: path.clone(),
                name: entry.name.clone(),
                percent: entry.percent,
                battery_type: entry.battery_type.clone(),
                quantity: entry.quantity,
                low: true,
                threshold_percent: entry.threshold_percent,
                last_replaced: entry.last_replaced,
                configured: entry.configured,
            });
            let bucket = shopping
                .entry(entry.battery_type.clone())
                .or_insert_with(|| (0, Vec::new()));
            bucket.0 = bucket.0.saturating_add(entry.quantity);
            bucket.1.push(entry.name.clone());
        }

        let shopping_list: Vec<BatteryShoppingItem> = shopping
            .into_iter()
            .map(|(battery_type, (quantity, mut devices))| {
                devices.sort();
                devices.dedup();
                BatteryShoppingItem {
                    battery_type,
                    quantity,
                    devices,
                }
            })
            .collect();

        BatterySummary {
            generated_at: now,
            total: self.batteries.len(),
            low_total: low_devices.len(),
            low_threshold_percent: self.low_battery_percent,
            low_devices,
            shopping_list,
            unseen,
        }
    }

    /// Records one numeric `battery@1` percentage reading and returns any alerts, summary
    /// changes and watchdog recovery caused by it.
    ///
    /// # Errors
    ///
    /// Returns [`HealthError::InvalidReading`] for a value outside `0..=100` or a non-finite
    /// value, and [`HealthError::TooMany`] when an unconfigured battery would exceed the cap.
    pub fn observe_battery(
        &mut self,
        path: &str,
        percent: f64,
        at: DateTime<Utc>,
    ) -> HealthResult<Vec<HealthOutput>> {
        self.observe_battery_reading(
            path,
            BatteryReading {
                percent: Some(percent),
                low: None,
            },
            at,
        )
    }

    /// Records one normalized `battery@1` reading (numeric percentage, explicit low-battery
    /// signal, or both) and returns any alerts, summary changes and watchdog recovery caused
    /// by it.
    ///
    /// # Errors
    ///
    /// Returns [`HealthError::InvalidReading`] when a percentage is outside `0..=100` or
    /// non-finite, or when the reading carries neither a percentage nor a low-battery signal,
    /// and [`HealthError::TooMany`] when an unconfigured battery would exceed the cap.
    pub fn observe_battery_reading(
        &mut self,
        path: &str,
        reading: BatteryReading,
        at: DateTime<Utc>,
    ) -> HealthResult<Vec<HealthOutput>> {
        if let Some(percent) = reading.percent {
            if !percent.is_finite() || !(0.0..=100.0).contains(&percent) {
                return Err(HealthError::InvalidReading {
                    path: path.to_owned(),
                    reason: format!("{percent} is not a finite percentage in 0..=100"),
                });
            }
        } else if reading.low.is_none() {
            return Err(HealthError::InvalidReading {
                path: path.to_owned(),
                reason: "battery reading carries neither a percentage nor a low-battery status"
                    .to_owned(),
            });
        }

        let mut created = false;
        if !self.batteries.contains_key(path) {
            if self.batteries.len() >= MAX_BATTERIES {
                return Err(HealthError::TooMany {
                    what: "batteries",
                    actual: self.batteries.len() + 1,
                    max: MAX_BATTERIES,
                });
            }
            self.batteries.insert(
                path.to_owned(),
                BatteryEntry {
                    name: path.to_owned(),
                    battery_type: "unknown".to_owned(),
                    quantity: 1,
                    configured: false,
                    threshold_percent: self.low_battery_percent,
                    percent: None,
                    last_seen: None,
                    last_replaced: None,
                    low: false,
                },
            );
            created = true;
        }
        if !self.watches.contains_key(path) && self.watches.len() < MAX_WATCHED_THINGS {
            self.watches.insert(
                path.to_owned(),
                WatchEntry {
                    name: path.to_owned(),
                    stale_after_secs: self.stale_after_secs,
                    last_seen: None,
                    phase: WatchPhase::NeverSeen,
                },
            );
        }

        let mut outputs = Vec::new();
        let changed;
        {
            let entry = self
                .batteries
                .get_mut(path)
                .expect("battery entry was just inserted");
            let previous_percent = entry.percent;
            let was_unseen = entry.last_seen.is_none();
            let was_low = entry.low;
            entry.percent = reading.percent;
            entry.last_seen = Some(at);
            entry.low = match (reading.percent, reading.low) {
                (Some(percent), Some(low_flag)) => percent <= entry.threshold_percent || low_flag,
                (Some(percent), None) => percent <= entry.threshold_percent,
                (None, Some(low_flag)) => low_flag,
                (None, None) => unreachable!("validated above"),
            };

            changed = created
                || was_unseen
                || previous_percent != entry.percent
                || was_low != entry.low;
            if was_low != entry.low {
                outputs.push(HealthOutput::BatteryAlert(BatteryAlert {
                    path: path.to_owned(),
                    name: entry.name.clone(),
                    percent: entry.percent,
                    threshold_percent: entry.threshold_percent,
                    battery_type: entry.battery_type.clone(),
                    quantity: entry.quantity,
                    kind: if entry.low {
                        BatteryAlertKind::Low
                    } else {
                        BatteryAlertKind::Recovered
                    },
                    at,
                }));
            }
        }

        // Publish a summary whenever the reading changed the inventory. Repeating an identical
        // reading is a heartbeat, not news, and must not rewrite the retained summary.
        if changed {
            outputs.push(HealthOutput::BatterySummary(self.summary(at)));
        }
        outputs.extend(self.observe_watch(path, at));
        Ok(outputs)
    }

    /// Records activity on a watched Thing and returns an online transition when it recovers.
    pub fn observe_watch(&mut self, path: &str, at: DateTime<Utc>) -> Vec<HealthOutput> {
        let Some(entry) = self.watches.get_mut(path) else {
            return Vec::new();
        };
        let previous_phase = entry.phase;
        entry.last_seen = Some(at);
        if previous_phase == WatchPhase::Online {
            return Vec::new();
        }
        entry.phase = WatchPhase::Online;
        if previous_phase == WatchPhase::NeverSeen {
            // The first observation is not a recovery, and a late subscriber does not need a
            // synthetic online event for a Thing it has never seen go stale.
            return Vec::new();
        }
        vec![HealthOutput::Stale(HealthStale {
            path: path.to_owned(),
            name: entry.name.clone(),
            state: StaleState::Online,
            never_seen: false,
            last_seen: Some(at),
            silent_secs: 0,
            stale_after_secs: entry.stale_after_secs,
            evaluated_at: at,
        })]
    }

    /// Records one state-bearing Fact for a tracked Thing.
    ///
    /// Returns one report when the extracted state key changes, and nothing when the payload
    /// carries no recognizable state or repeats the current state.
    pub fn observe_state(
        &mut self,
        path: &str,
        payload: &Value,
        at: DateTime<Utc>,
    ) -> Vec<HealthOutput> {
        let Some(key) = state_key_from_payload(payload) else {
            return Vec::new();
        };
        let Some(tracker) = self.trackers.get_mut(path) else {
            return Vec::new();
        };
        if tracker.current.as_deref() == Some(key.as_str()) {
            return Vec::new();
        }

        let previous_state = tracker.current.clone();
        let previous_since = tracker.since;
        let previous_elapsed =
            previous_since.map(|since| at.signed_duration_since(since).num_seconds().max(0) as u64);

        tracker.current = Some(key.clone());
        tracker.since = Some(at);
        tracker.milestones_sent.clear();

        vec![HealthOutput::TimeInState(HealthTimeInState {
            path: path.to_owned(),
            name: tracker.name.clone(),
            state: key,
            since: at,
            elapsed_secs: 0,
            milestone_secs: None,
            previous_state,
            previous_elapsed_secs: previous_elapsed,
            changed: true,
            evaluated_at: at,
        })]
    }

    /// Advances every watchdog and time-in-state tracker to `now`.
    ///
    /// Returns only transitions: the first stale report for a silent Thing, its recovery, and
    /// each milestone crossed since the last evaluation.
    pub fn evaluate(&mut self, now: DateTime<Utc>) -> Vec<HealthOutput> {
        let mut outputs = Vec::new();
        let started_at = self.started_at;

        for (path, entry) in &mut self.watches {
            let silent = entry.silent_secs(now, started_at);
            let should_be_stale = silent >= entry.stale_after_secs;
            match (entry.phase, should_be_stale) {
                (WatchPhase::Stale, false) => {
                    entry.phase = WatchPhase::Online;
                    outputs.push(HealthOutput::Stale(HealthStale {
                        path: path.clone(),
                        name: entry.name.clone(),
                        state: StaleState::Online,
                        never_seen: false,
                        last_seen: entry.last_seen,
                        silent_secs: silent,
                        stale_after_secs: entry.stale_after_secs,
                        evaluated_at: now,
                    }));
                }
                (WatchPhase::NeverSeen | WatchPhase::Online, true) => {
                    entry.phase = WatchPhase::Stale;
                    outputs.push(HealthOutput::Stale(HealthStale {
                        path: path.clone(),
                        name: entry.name.clone(),
                        state: StaleState::Stale,
                        never_seen: entry.last_seen.is_none(),
                        last_seen: entry.last_seen,
                        silent_secs: silent,
                        stale_after_secs: entry.stale_after_secs,
                        evaluated_at: now,
                    }));
                }
                _ => {}
            }
        }

        let milestones = self.milestones.clone();
        for (path, tracker) in &mut self.trackers {
            let (Some(state), Some(since)) = (tracker.current.as_ref(), tracker.since) else {
                continue;
            };
            let elapsed = now.signed_duration_since(since).num_seconds().max(0) as u64;
            for milestone in &milestones {
                if elapsed >= *milestone && tracker.milestones_sent.insert(*milestone) {
                    outputs.push(HealthOutput::TimeInState(HealthTimeInState {
                        path: path.clone(),
                        name: tracker.name.clone(),
                        state: state.clone(),
                        since,
                        elapsed_secs: elapsed,
                        milestone_secs: Some(*milestone),
                        previous_state: None,
                        previous_elapsed_secs: None,
                        changed: false,
                        evaluated_at: now,
                    }));
                }
            }
        }

        outputs
    }

    /// Audits configured Flow targets and Room lists against `live_paths`.
    ///
    /// Returns `None` when the report is byte-for-byte identical to the last one this reducer
    /// produced, so the retained audit Fact is not rewritten on every idle tick.
    pub fn audit(
        &mut self,
        now: DateTime<Utc>,
        live_paths: &BTreeSet<String>,
    ) -> Option<HealthOutput> {
        let mut dangling_targets = Vec::new();

        for flow in &self.flows {
            for target in &flow.target_paths {
                if !live_paths.contains(target) {
                    dangling_targets.push(DanglingTarget {
                        source_kind: AuditedSourceKind::Flow,
                        source_id: flow.id.clone(),
                        source_name: flow.name.clone(),
                        path: target.clone(),
                    });
                }
            }
        }
        for room in &self.rooms {
            for target in &room.device_paths {
                if !live_paths.contains(target) {
                    dangling_targets.push(DanglingTarget {
                        source_kind: AuditedSourceKind::Room,
                        source_id: room.id.clone(),
                        source_name: room.name.clone(),
                        path: target.clone(),
                    });
                }
            }
        }

        let roomed: BTreeSet<&str> = self
            .rooms
            .iter()
            .flat_map(|room| room.device_paths.iter().map(String::as_str))
            .collect();

        let unroomed_things: Vec<String> = live_paths
            .iter()
            .filter(|path| !is_ignored(path, &self.ignore_prefixes))
            .filter(|path| !roomed.contains(path.as_str()))
            .cloned()
            .collect();

        let started_at = self.started_at;
        let stale_things: Vec<String> = self
            .watches
            .iter()
            .filter(|(_, entry)| entry.silent_secs(now, started_at) >= entry.stale_after_secs)
            .map(|(path, _)| path.clone())
            .collect();

        let mut key = Vec::new();
        key.push(format!("live:{}", live_paths.len()));
        key.push(format!("flows:{}", self.flows.len()));
        key.push(format!("rooms:{}", self.rooms.len()));
        for target in &dangling_targets {
            key.push(format!(
                "d:{:?}:{}:{}:{}",
                target.source_kind, target.source_id, target.source_name, target.path
            ));
        }
        for path in &unroomed_things {
            key.push(format!("u:{path}"));
        }
        for path in &stale_things {
            key.push(format!("s:{path}"));
        }
        let fingerprint = key.join("|");
        if self.last_audit_fingerprint.as_deref() == Some(fingerprint.as_str()) {
            return None;
        }
        self.last_audit_fingerprint = Some(fingerprint);

        Some(HealthOutput::Audit(HealthAudit {
            generated_at: now,
            live_things: live_paths.len(),
            checked_flows: self.flows.len(),
            checked_rooms: self.rooms.len(),
            dangling_targets,
            unroomed_things,
            stale_things,
        }))
    }

    /// Records that `path`'s cells were replaced, clearing its low latch.
    ///
    /// The next real reading re-evaluates the threshold, so a replacement that did not fix the
    /// underlying device raises a fresh low alert rather than staying silently cleared.
    ///
    /// # Errors
    ///
    /// Returns [`HealthError::UnknownBattery`] when `path` has never been configured or seen.
    pub fn mark_replaced(
        &mut self,
        path: &str,
        at: DateTime<Utc>,
    ) -> HealthResult<Vec<HealthOutput>> {
        let Some(entry) = self.batteries.get_mut(path) else {
            return Err(HealthError::UnknownBattery(path.to_owned()));
        };
        entry.last_replaced = Some(at);
        entry.low = false;
        Ok(vec![HealthOutput::BatterySummary(self.summary(at))])
    }

    /// Returns the recorded replacement time for `path`.
    pub fn last_replaced(&self, path: &str) -> Option<DateTime<Utc>> {
        self.batteries
            .get(path)
            .and_then(|entry| entry.last_replaced)
    }

    /// Returns the current low flag for `path`.
    pub fn is_low(&self, path: &str) -> Option<bool> {
        self.batteries.get(path).map(|entry| entry.low)
    }

    /// Returns a read-only snapshot of one battery.
    pub fn battery(&self, path: &str) -> Option<BatterySnapshot> {
        self.batteries.get(path).map(|entry| BatterySnapshot {
            path: path.to_owned(),
            name: entry.name.clone(),
            battery_type: entry.battery_type.clone(),
            quantity: entry.quantity,
            configured: entry.configured,
            threshold_percent: entry.threshold_percent,
            percent: entry.percent,
            last_seen: entry.last_seen,
            last_replaced: entry.last_replaced,
            low: entry.low,
        })
    }
}

/// Read-only view of one tracked battery.
#[derive(Debug, Clone, PartialEq)]
pub struct BatterySnapshot {
    /// Thing path.
    pub path: String,
    /// Display name.
    pub name: String,
    /// Battery type label.
    pub battery_type: String,
    /// Cells needed.
    pub quantity: u32,
    /// Whether operator metadata exists.
    pub configured: bool,
    /// Applied threshold.
    pub threshold_percent: f64,
    /// Last reported percentage.
    pub percent: Option<f64>,
    /// Last observation time.
    pub last_seen: Option<DateTime<Utc>>,
    /// Last replacement time.
    pub last_replaced: Option<DateTime<Utc>>,
    /// Current low flag.
    pub low: bool,
}

/// Normalized battery observation extracted from a `battery@1` payload.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BatteryReading {
    /// Numeric battery percentage in `0.0..=100.0`, when reported.
    pub percent: Option<f64>,
    /// Explicit low-battery signal (`low`, `battery_low`, `charge_level`, `state`,
    /// `replace`), when reported.
    pub low: Option<bool>,
}

/// Extracts a battery percentage from a `battery@1` payload.
///
/// `level` is the normalized field used by the workspace's battery schema; `percent`,
/// `battery` and `battery_level` are accepted as documented aliases. A numeric string with an
/// optional trailing `%` is accepted because some bridges stringify percentages.
pub fn battery_percent_from_payload(payload: &Value) -> Option<f64> {
    for key in ["level", "percent", "battery", "battery_level"] {
        let Some(value) = payload.get(key) else {
            continue;
        };
        let parsed = value.as_f64().or_else(|| {
            value
                .as_str()
                .and_then(|raw| raw.trim().trim_end_matches('%').trim().parse::<f64>().ok())
        });
        if let Some(percent) = parsed {
            if percent.is_finite() && (0.0..=100.0).contains(&percent) {
                return Some(percent);
            }
        }
    }
    None
}

/// Extracts an explicit low-battery status from a `battery@1` payload.
///
/// Accepts canonical boolean `low` (and alias `battery_low`), qualitative `charge_level` /
/// `bat_charge_level` strings (`warning`, `critical`, `low` vs `ok`, `normal`, `good`,
/// `full`, `high`, `healthy`) or Matter `BatChargeLevel` integers (`0` = ok, `1` = warning,
/// `2` = critical), qualitative `state` strings, and boolean `replace`.
pub fn battery_low_from_payload(payload: &Value) -> Option<bool> {
    for key in ["low", "battery_low"] {
        if let Some(flag) = payload.get(key).and_then(Value::as_bool) {
            return Some(flag);
        }
    }
    for key in ["charge_level", "bat_charge_level"] {
        let Some(value) = payload.get(key) else {
            continue;
        };
        if let Some(raw) = value.as_str() {
            if let Some(flag) = low_from_status_word(raw) {
                return Some(flag);
            }
        }
        if let Some(code) = value.as_u64() {
            match code {
                0 => return Some(false),
                1 | 2 => return Some(true),
                _ => {}
            }
        }
    }
    if let Some(raw) = payload.get("state").and_then(Value::as_str) {
        if let Some(flag) = low_from_status_word(raw) {
            return Some(flag);
        }
    }
    if let Some(replace) = payload.get("replace").and_then(Value::as_bool) {
        return Some(replace);
    }
    None
}

fn low_from_status_word(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "warning" | "critical" | "low" | "empty" | "replace" => Some(true),
        "ok" | "normal" | "good" | "full" | "high" | "healthy" => Some(false),
        _ => None,
    }
}

/// Extracts a normalized [`BatteryReading`] from a `battery@1` payload.
///
/// Returns `None` only when the payload carries neither a usable percentage nor a usable
/// low-battery status.
pub fn battery_reading_from_payload(payload: &Value) -> Option<BatteryReading> {
    let percent = battery_percent_from_payload(payload);
    let low = battery_low_from_payload(payload);
    if percent.is_none() && low.is_none() {
        return None;
    }
    Some(BatteryReading { percent, low })
}

/// Extracts a stable state key from a state-bearing Fact payload.
///
/// Priority is `state` (string), `on` (boolean), `level` (number) and `value` (scalar), which
/// covers binary sensors, switches and dimmers without guessing at vendor payloads. The key is
/// bounded and deterministic so it is safe to publish and compare.
pub fn state_key_from_payload(payload: &Value) -> Option<String> {
    if let Some(state) = payload.get("state").and_then(Value::as_str) {
        return bounded_key(state);
    }
    if let Some(on) = payload.get("on").and_then(Value::as_bool) {
        return Some(if on { "on" } else { "off" }.to_owned());
    }
    if let Some(level) = payload.get("level").and_then(Value::as_f64) {
        if level.is_finite() {
            return Some(format!("level:{level:.3}"));
        }
    }
    if let Some(value) = payload.get("value") {
        if let Some(text) = value.as_str() {
            return bounded_key(text);
        }
        if let Some(flag) = value.as_bool() {
            return Some(if flag { "on" } else { "off" }.to_owned());
        }
        if let Some(number) = value.as_f64() {
            if number.is_finite() {
                return Some(format!("value:{number}"));
            }
        }
    }
    None
}

fn bounded_key(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(64).collect())
}

fn is_ignored(path: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|prefix| {
        path.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BatteryConfig, StateTrackerConfig};
    use serde_json::json;

    fn at(raw: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(raw)
            .expect("valid timestamp")
            .with_timezone(&Utc)
    }

    fn base_config() -> HealthConfig {
        HealthConfig::new("/adapters/health")
            .with_low_battery_percent(20.0)
            .with_stale_after_secs(60)
            .with_time_in_state_milestones_secs(vec![5, 60])
            .with_battery(BatteryConfig::new(
                "/home/hallway/sensor",
                "Hallway Sensor",
                "CR2032",
                1,
            ))
            .with_battery(BatteryConfig::new(
                "/home/kitchen/sensor",
                "Kitchen Sensor",
                "CR2032",
                2,
            ))
    }

    fn summary_of(outputs: &[HealthOutput]) -> &BatterySummary {
        outputs
            .iter()
            .find_map(|output| match output {
                HealthOutput::BatterySummary(summary) => Some(summary),
                _ => None,
            })
            .expect("summary")
    }

    fn alert_of(outputs: &[HealthOutput]) -> &BatteryAlert {
        outputs
            .iter()
            .find_map(|output| match output {
                HealthOutput::BatteryAlert(alert) => Some(alert),
                _ => None,
            })
            .expect("alert")
    }

    #[test]
    fn low_readings_raise_one_alert_and_group_the_shopping_list() {
        let mut reducer =
            HealthAuditorReducer::new(&base_config(), at("2026-01-01T00:00:00Z")).expect("new");
        let outputs = reducer
            .observe_battery("/home/hallway/sensor", 15.0, at("2026-01-01T01:00:00Z"))
            .expect("reading");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Low);
        let summary = summary_of(&outputs);
        assert_eq!(summary.low_total, 1);
        assert_eq!(summary.total, 2);
        assert_eq!(summary.shopping_list.len(), 1);
        assert_eq!(summary.shopping_list[0].quantity, 1);
        assert_eq!(summary.unseen, vec!["/home/kitchen/sensor".to_owned()]);

        let outputs = reducer
            .observe_battery("/home/kitchen/sensor", 10.0, at("2026-01-01T01:01:00Z"))
            .expect("reading");
        let summary = summary_of(&outputs);
        assert_eq!(summary.low_total, 2);
        assert_eq!(summary.shopping_list[0].quantity, 3);
        assert_eq!(summary.shopping_list[0].devices.len(), 2);

        let outputs = reducer
            .observe_battery("/home/hallway/sensor", 80.0, at("2026-01-01T01:02:00Z"))
            .expect("reading");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Recovered);
        assert_eq!(summary_of(&outputs).low_total, 1);
    }

    #[test]
    fn repeating_a_reading_does_not_rewrite_the_summary() {
        let mut reducer =
            HealthAuditorReducer::new(&base_config(), at("2026-01-01T00:00:00Z")).expect("new");
        let first = reducer
            .observe_battery("/home/hallway/sensor", 55.0, at("2026-01-01T01:00:00Z"))
            .expect("reading");
        assert_eq!(first.len(), 1);
        let second = reducer
            .observe_battery("/home/hallway/sensor", 55.0, at("2026-01-01T01:01:00Z"))
            .expect("reading");
        assert!(second.is_empty(), "identical reading is a heartbeat");
    }

    #[test]
    fn replacement_resets_the_latch_and_a_still_low_reading_re_alerts() {
        let mut reducer =
            HealthAuditorReducer::new(&base_config(), at("2026-01-01T00:00:00Z")).expect("new");
        reducer
            .observe_battery("/home/hallway/sensor", 5.0, at("2026-01-01T01:00:00Z"))
            .expect("reading");
        assert_eq!(reducer.is_low("/home/hallway/sensor"), Some(true));

        let outputs = reducer
            .mark_replaced("/home/hallway/sensor", at("2026-01-01T02:00:00Z"))
            .expect("replace");
        assert_eq!(summary_of(&outputs).low_total, 0);
        assert_eq!(reducer.is_low("/home/hallway/sensor"), Some(false));
        assert_eq!(
            reducer.last_replaced("/home/hallway/sensor"),
            Some(at("2026-01-01T02:00:00Z"))
        );

        let outputs = reducer
            .observe_battery("/home/hallway/sensor", 6.0, at("2026-01-01T02:01:00Z"))
            .expect("reading");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Low);
    }

    #[test]
    fn unknown_battery_is_tracked_under_unknown_type() {
        let mut reducer =
            HealthAuditorReducer::new(&base_config(), at("2026-01-01T00:00:00Z")).expect("new");
        let outputs = reducer
            .observe_battery("/home/attic/probe", 3.0, at("2026-01-01T01:00:00Z"))
            .expect("reading");
        let summary = summary_of(&outputs);
        assert_eq!(summary.shopping_list[0].battery_type, "unknown");
        assert!(!summary.low_devices[0].configured);
        assert!(reducer.is_watched("/home/attic/probe"));
    }

    #[test]
    fn invalid_readings_are_refused() {
        let mut reducer =
            HealthAuditorReducer::new(&base_config(), at("2026-01-01T00:00:00Z")).expect("new");
        for percent in [-1.0, 100.5, f64::NAN, f64::INFINITY] {
            assert!(matches!(
                reducer.observe_battery(
                    "/home/hallway/sensor",
                    percent,
                    at("2026-01-01T01:00:00Z")
                ),
                Err(HealthError::InvalidReading { .. })
            ));
        }
    }

    #[test]
    fn watchdog_reports_stale_once_then_recovers() {
        let mut reducer =
            HealthAuditorReducer::new(&base_config(), at("2026-01-01T00:00:00Z")).expect("new");
        assert!(reducer.evaluate(at("2026-01-01T00:00:30Z")).is_empty());

        let outputs = reducer.evaluate(at("2026-01-01T00:01:01Z"));
        assert_eq!(outputs.len(), 2, "both configured batteries are watched");
        for output in &outputs {
            match output {
                HealthOutput::Stale(stale) => {
                    assert_eq!(stale.state, StaleState::Stale);
                    assert!(stale.never_seen);
                }
                _ => panic!("expected stale output"),
            }
        }
        assert!(reducer.evaluate(at("2026-01-01T00:02:00Z")).is_empty());

        let outputs = reducer.observe_watch("/home/hallway/sensor", at("2026-01-01T00:03:00Z"));
        assert_eq!(outputs.len(), 1);
        match &outputs[0] {
            HealthOutput::Stale(stale) => assert_eq!(stale.state, StaleState::Online),
            _ => panic!("expected online output"),
        }
        let outputs = reducer.evaluate(at("2026-01-01T00:04:02Z"));
        assert!(outputs.iter().any(|output| matches!(
            output,
            HealthOutput::Stale(stale) if stale.path == "/home/hallway/sensor" && !stale.never_seen
        )));
    }

    #[test]
    fn audit_lists_dangling_unroomed_and_stale_and_deduplicates() {
        let config = base_config()
            .with_audit_flow(
                crate::config::AuditFlowConfig::new("welcome", "Welcome Home")
                    .with_target_paths(["/home/hallway/sensor", "/home/missing"]),
            )
            .with_audit_room(
                crate::config::AuditRoomConfig::new("hall", "Hall")
                    .with_device_paths(["/home/hallway/sensor"]),
            );
        let mut reducer =
            HealthAuditorReducer::new(&config, at("2026-01-01T00:00:00Z")).expect("new");
        let live: BTreeSet<String> = [
            "/home/hallway/sensor",
            "/home/kitchen/sensor",
            "/home/kitchen/lamp",
            "/adapters/health/battery",
            "/system/bus",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let output = reducer
            .audit(at("2026-01-01T00:02:00Z"), &live)
            .expect("changed audit");
        let HealthOutput::Audit(audit) = output else {
            panic!("expected audit");
        };
        assert_eq!(audit.dangling_targets.len(), 1);
        assert_eq!(audit.dangling_targets[0].path, "/home/missing");
        assert_eq!(
            audit.unroomed_things,
            vec![
                "/home/kitchen/lamp".to_owned(),
                "/home/kitchen/sensor".to_owned()
            ]
        );
        assert_eq!(audit.stale_things.len(), 2);
        assert_eq!(audit.live_things, 5);

        assert!(reducer.audit(at("2026-01-01T00:03:00Z"), &live).is_none());

        let mut changed = live.clone();
        changed.insert("/home/missing".to_owned());
        let output = reducer
            .audit(at("2026-01-01T00:03:01Z"), &changed)
            .expect("changed audit");
        let HealthOutput::Audit(audit) = output else {
            panic!("expected audit");
        };
        assert!(audit.dangling_targets.is_empty());
    }

    #[test]
    fn time_in_state_reports_changes_and_each_milestone_once() {
        let config = base_config().with_state_tracker(StateTrackerConfig::new(
            "/home/hallway/light",
            "Hallway Light",
        ));
        let mut reducer =
            HealthAuditorReducer::new(&config, at("2026-01-01T00:00:00Z")).expect("new");

        let outputs = reducer.observe_state(
            "/home/hallway/light",
            &json!({"on": true}),
            at("2026-01-01T01:00:00Z"),
        );
        assert_eq!(outputs.len(), 1);
        let HealthOutput::TimeInState(first) = &outputs[0] else {
            panic!("expected time-in-state");
        };
        assert_eq!(first.state, "on");
        assert!(first.changed);
        assert_eq!(first.elapsed_secs, 0);

        assert!(reducer
            .observe_state(
                "/home/hallway/light",
                &json!({"on": true}),
                at("2026-01-01T01:00:10Z")
            )
            .is_empty());

        let outputs = reducer.evaluate(at("2026-01-01T01:00:07Z"));
        let milestone = outputs
            .iter()
            .find_map(|output| match output {
                HealthOutput::TimeInState(report) if report.milestone_secs == Some(5) => {
                    Some(report)
                }
                _ => None,
            })
            .expect("5s milestone");
        assert!(!milestone.changed);
        assert_eq!(milestone.state, "on");

        // Evaluation time went backwards relative to the previous call; the tracker still
        // reports each milestone at most once.
        assert!(reducer
            .evaluate(at("2026-01-01T01:00:10Z"))
            .iter()
            .all(|output| !matches!(
                output,
                HealthOutput::TimeInState(report) if report.milestone_secs == Some(5)
            )));

        let outputs = reducer.observe_state(
            "/home/hallway/light",
            &json!({"on": false}),
            at("2026-01-01T01:01:00Z"),
        );
        let HealthOutput::TimeInState(second) = &outputs[0] else {
            panic!("expected time-in-state");
        };
        assert_eq!(second.state, "off");
        assert_eq!(second.previous_state.as_deref(), Some("on"));
        assert_eq!(second.previous_elapsed_secs, Some(60));
        assert!(second.changed);
    }

    #[test]
    fn payload_extractors_are_bounded_and_deterministic() {
        assert_eq!(
            battery_percent_from_payload(&json!({"level": 42})),
            Some(42.0)
        );
        assert_eq!(
            battery_percent_from_payload(&json!({"battery": "12%"})),
            Some(12.0)
        );
        assert_eq!(battery_percent_from_payload(&json!({"level": 101})), None);
        assert_eq!(
            state_key_from_payload(&json!({"on": true})).as_deref(),
            Some("on")
        );
        assert_eq!(
            state_key_from_payload(&json!({"state": "playing"})).as_deref(),
            Some("playing")
        );
        assert_eq!(
            state_key_from_payload(&json!({"level": 0.5})).as_deref(),
            Some("level:0.500")
        );
        assert!(state_key_from_payload(&json!({"unrelated": 1})).is_none());
    }

    #[test]
    fn battery_low_flag_without_percent_raises_alert_updates_summary_and_recovers() {
        let mut reducer =
            HealthAuditorReducer::new(&base_config(), at("2026-01-01T00:00:00Z")).expect("new");

        let reading = battery_reading_from_payload(&json!({"low": true})).expect("reading");
        assert_eq!(reading.percent, None);
        assert_eq!(reading.low, Some(true));

        let outputs = reducer
            .observe_battery_reading("/home/hallway/sensor", reading, at("2026-01-01T01:00:00Z"))
            .expect("observe");
        let alert = alert_of(&outputs);
        assert_eq!(alert.kind, BatteryAlertKind::Low);
        assert_eq!(alert.percent, None);
        let summary = summary_of(&outputs);
        assert_eq!(summary.low_total, 1);
        assert_eq!(summary.low_devices[0].percent, None);
        assert_eq!(summary.shopping_list[0].quantity, 1);
        assert_eq!(summary.unseen, vec!["/home/kitchen/sensor".to_owned()]);

        // Repeating the same flag-only low state is a heartbeat.
        let repeat = reducer
            .observe_battery_reading("/home/hallway/sensor", reading, at("2026-01-01T01:05:00Z"))
            .expect("repeat");
        assert!(repeat.is_empty());

        // Clearing low without a percentage emits a recovery alert and clears low_devices.
        let ok = battery_reading_from_payload(&json!({"low": false})).expect("reading");
        let outputs = reducer
            .observe_battery_reading("/home/hallway/sensor", ok, at("2026-01-01T01:10:00Z"))
            .expect("recover");
        let alert = alert_of(&outputs);
        assert_eq!(alert.kind, BatteryAlertKind::Recovered);
        assert_eq!(alert.percent, None);
        let summary = summary_of(&outputs);
        assert_eq!(summary.low_total, 0);
        assert!(summary.low_devices.is_empty());
        assert_eq!(summary.unseen, vec!["/home/kitchen/sensor".to_owned()]);

        let ok_repeat = reducer
            .observe_battery_reading("/home/hallway/sensor", ok, at("2026-01-01T01:15:00Z"))
            .expect("repeat ok");
        assert!(ok_repeat.is_empty());
    }

    #[test]
    fn battery_charge_level_and_state_without_percent_drive_alerts_and_recovery() {
        let mut reducer =
            HealthAuditorReducer::new(&base_config(), at("2026-01-01T00:00:00Z")).expect("new");

        let warn =
            battery_reading_from_payload(&json!({"charge_level": "warning"})).expect("warning");
        let outputs = reducer
            .observe_battery_reading("/home/living/trv", warn, at("2026-01-01T01:00:00Z"))
            .expect("warn");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Low);
        assert_eq!(alert_of(&outputs).percent, None);
        assert_eq!(summary_of(&outputs).low_total, 1);
        assert_eq!(summary_of(&outputs).shopping_list[0].battery_type, "unknown");
        assert!(reducer.is_watched("/home/living/trv"));

        // Escalating from Warning to Critical stays low without emitting a duplicate alert.
        let critical =
            battery_reading_from_payload(&json!({"charge_level": "Critical"})).expect("critical");
        let outputs = reducer
            .observe_battery_reading("/home/living/trv", critical, at("2026-01-01T01:05:00Z"))
            .expect("critical");
        assert!(outputs.is_empty());

        // Returning to Ok clears cleanly.
        let ok = battery_reading_from_payload(&json!({"charge_level": "ok"})).expect("ok");
        let outputs = reducer
            .observe_battery_reading("/home/living/trv", ok, at("2026-01-01T01:10:00Z"))
            .expect("ok");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Recovered);
        assert_eq!(summary_of(&outputs).low_total, 0);

        // Matter numeric BatChargeLevel enum (2 = Critical, 0 = Ok).
        let raw_crit = battery_reading_from_payload(&json!({"charge_level": 2})).expect("code 2");
        let outputs = reducer
            .observe_battery_reading("/home/living/trv", raw_crit, at("2026-01-01T01:20:00Z"))
            .expect("code 2");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Low);

        let raw_ok = battery_reading_from_payload(&json!({"charge_level": 0})).expect("code 0");
        let outputs = reducer
            .observe_battery_reading("/home/living/trv", raw_ok, at("2026-01-01T01:25:00Z"))
            .expect("code 0");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Recovered);

        // Qualitative `state` field (warning -> normal).
        let state_warn =
            battery_reading_from_payload(&json!({"state": "warning"})).expect("state warning");
        let outputs = reducer
            .observe_battery_reading("/home/living/trv", state_warn, at("2026-01-01T01:30:00Z"))
            .expect("state warning");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Low);

        let state_normal =
            battery_reading_from_payload(&json!({"state": "normal"})).expect("state normal");
        let outputs = reducer
            .observe_battery_reading("/home/living/trv", state_normal, at("2026-01-01T01:35:00Z"))
            .expect("state normal");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Recovered);
    }

    #[test]
    fn flag_only_low_battery_respects_mark_replaced_and_first_healthy_leaves_unseen() {
        let mut reducer =
            HealthAuditorReducer::new(&base_config(), at("2026-01-01T00:00:00Z")).expect("new");

        // First-ever reading is healthy flag-only: device leaves `unseen` without raising an alert.
        let healthy = battery_reading_from_payload(&json!({"low": false})).expect("healthy");
        let outputs = reducer
            .observe_battery_reading(
                "/home/kitchen/sensor",
                healthy,
                at("2026-01-01T00:10:00Z"),
            )
            .expect("healthy");
        assert_eq!(outputs.len(), 1);
        assert_eq!(
            summary_of(&outputs).unseen,
            vec!["/home/hallway/sensor".to_owned()]
        );

        let low = battery_reading_from_payload(&json!({"low": true})).expect("low");
        reducer
            .observe_battery_reading("/home/hallway/sensor", low, at("2026-01-01T01:00:00Z"))
            .expect("low");
        let replaced = reducer
            .mark_replaced("/home/hallway/sensor", at("2026-01-01T02:00:00Z"))
            .expect("replace");
        assert_eq!(summary_of(&replaced).low_total, 0);
        assert_eq!(reducer.is_low("/home/hallway/sensor"), Some(false));

        // Still reporting `low: true` after replacement re-alerts.
        let outputs = reducer
            .observe_battery_reading("/home/hallway/sensor", low, at("2026-01-01T02:05:00Z"))
            .expect("still low");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Low);
        assert_eq!(alert_of(&outputs).percent, None);
    }

    #[test]
    fn explicit_low_flag_with_percent_honors_both_flag_and_threshold() {
        let mut reducer =
            HealthAuditorReducer::new(&base_config(), at("2026-01-01T00:00:00Z")).expect("new");

        // High percentage with explicit `low: true` still raises a low alert.
        let high_but_low =
            battery_reading_from_payload(&json!({"level": 75.0, "low": true})).expect("reading");
        let outputs = reducer
            .observe_battery_reading(
                "/home/hallway/sensor",
                high_but_low,
                at("2026-01-01T01:00:00Z"),
            )
            .expect("observe");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Low);
        assert_eq!(alert_of(&outputs).percent, Some(75.0));

        // Clearing `low: false` while percentage is above threshold recovers.
        let high_ok =
            battery_reading_from_payload(&json!({"level": 75.0, "low": false})).expect("reading");
        let outputs = reducer
            .observe_battery_reading("/home/hallway/sensor", high_ok, at("2026-01-01T01:05:00Z"))
            .expect("observe");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Recovered);
        assert_eq!(alert_of(&outputs).percent, Some(75.0));

        // Below threshold with `low: false` still raises a low alert from the numeric threshold.
        let below_threshold =
            battery_reading_from_payload(&json!({"level": 15.0, "low": false})).expect("reading");
        let outputs = reducer
            .observe_battery_reading(
                "/home/hallway/sensor",
                below_threshold,
                at("2026-01-01T01:10:00Z"),
            )
            .expect("observe");
        assert_eq!(alert_of(&outputs).kind, BatteryAlertKind::Low);
        assert_eq!(alert_of(&outputs).percent, Some(15.0));
    }

    #[test]
    fn empty_battery_reading_is_refused_and_low_extractor_handles_aliases() {
        let mut reducer =
            HealthAuditorReducer::new(&base_config(), at("2026-01-01T00:00:00Z")).expect("new");
        assert!(matches!(
            reducer.observe_battery_reading(
                "/home/hallway/sensor",
                BatteryReading {
                    percent: None,
                    low: None,
                },
                at("2026-01-01T01:00:00Z"),
            ),
            Err(HealthError::InvalidReading { .. })
        ));

        assert_eq!(battery_low_from_payload(&json!({"low": true})), Some(true));
        assert_eq!(
            battery_low_from_payload(&json!({"battery_low": false})),
            Some(false)
        );
        assert_eq!(
            battery_low_from_payload(&json!({"charge_level": "WARNING"})),
            Some(true)
        );
        assert_eq!(
            battery_low_from_payload(&json!({"charge_level": "critical"})),
            Some(true)
        );
        assert_eq!(
            battery_low_from_payload(&json!({"charge_level": "ok"})),
            Some(false)
        );
        assert_eq!(
            battery_low_from_payload(&json!({"charge_level": 1})),
            Some(true)
        );
        assert_eq!(
            battery_low_from_payload(&json!({"charge_level": 0})),
            Some(false)
        );
        assert_eq!(
            battery_low_from_payload(&json!({"state": "low"})),
            Some(true)
        );
        assert_eq!(
            battery_low_from_payload(&json!({"state": "normal"})),
            Some(false)
        );
        assert_eq!(
            battery_low_from_payload(&json!({"replace": true})),
            Some(true)
        );
        assert_eq!(battery_low_from_payload(&json!({"charging": true})), None);
        assert_eq!(battery_reading_from_payload(&json!({"charging": true})), None);
    }

    #[test]
    fn unknown_replacement_target_is_rejected() {
        let mut reducer =
            HealthAuditorReducer::new(&base_config(), at("2026-01-01T00:00:00Z")).expect("new");
        assert!(matches!(
            reducer.mark_replaced("/home/nope", at("2026-01-01T01:00:00Z")),
            Err(HealthError::UnknownBattery(_))
        ));
    }
}
