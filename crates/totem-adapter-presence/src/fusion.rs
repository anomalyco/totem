//! Pure, deterministic multi-source presence fusion with hysteresis and staleness decay.
//!
//! Every observation is scored by `base_weight * quality * decay`; votes are normalized
//! into `home`, `away` and `zone:<name>` scores, then a state machine applies enter/leave
//! thresholds plus an away-confirmation dwell timer so a single GPS bounce or a sleeping
//! phone can never flip a person from home to away.
//!
//! Two hardening rules live here:
//! - The evaluation clock is **monotonic**. A backward `clock.tick@1` or a rewound adapter
//!   clock can never revive an expired reading or move `updated_at` backwards.
//! - A caller-supplied `observed_at` is never trusted as "now": it must sit within
//!   `max_source_age` of the trusted clock and at most 60 seconds in the future, and it must
//!   be strictly newer than the stored reading for that source. All timestamp arithmetic
//!   uses checked operations, so extreme (year 262142) timestamps can never panic.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use thiserror::Error;
use totem_adapter_sdk::totem_core::{Event, Origin};

use crate::geo::{match_zone, ZoneConfig};
use crate::schemas::{
    is_valid_presence_state, is_valid_zone_token, PresenceSignal, PresenceSourceContribution,
    PresenceSourceKind, PresenceState, SignalPayload,
};

/// Maximum number of tracked people a single fusion engine will hold.
pub const MAX_TRACKED_PEOPLE: usize = 64;

/// Maximum number of distinct sources retained per person.
pub const MAX_SOURCES_PER_PERSON: usize = 32;

/// Hard upper bound for [`FusionConfig::max_source_age`] (24 hours).
pub const MAX_SOURCE_AGE: Duration = Duration::from_secs(86_400);

/// Hard upper bound for [`FusionConfig::away_confirm_duration`] (24 hours).
pub const MAX_AWAY_CONFIRM_DURATION: Duration = Duration::from_secs(86_400);

/// How far a caller-supplied `observed_at` may run ahead of the trusted clock (60 seconds).
pub const MAX_FUTURE_OBSERVED_AT_SECS: i64 = 60;

/// GPS readings worse than this are strongly discounted.
const GPS_HARD_ACCURACY_M: f64 = 2_000.0;

/// Discount applied to GPS readings between `gps_accuracy_max_m` and `GPS_HARD_ACCURACY_M`.
const GPS_POOR_ACCURACY_FACTOR: f64 = 0.1;

/// Multiplicative discount for a negative Wi-Fi vote so brief phone sleep is not a departure.
const WIFI_NEGATIVE_FACTOR: f64 = 0.6;

/// Multiplicative discount for a negative BLE vote.
const BLE_NEGATIVE_FACTOR: f64 = 0.5;

/// Confidence must move by at least this much to count as a state change.
const CONFIDENCE_EPSILON: f64 = 0.001;

/// Tunable fusion parameters.
#[derive(Debug, Clone)]
pub struct FusionConfig {
    /// Circular geofences; `"home"` is the home zone.
    pub zones: Vec<ZoneConfig>,
    /// Base weight of a GPS reading.
    pub gps_weight: f64,
    /// Base weight of a Wi-Fi reading.
    pub wifi_weight: f64,
    /// Base weight of a BLE reading.
    pub ble_weight: f64,
    /// Base weight of a manual override.
    pub manual_weight: f64,
    /// Exponential half-life for GPS weight.
    pub gps_half_life: Duration,
    /// Exponential half-life for Wi-Fi weight.
    pub wifi_half_life: Duration,
    /// Exponential half-life for BLE weight.
    pub ble_half_life: Duration,
    /// Exponential half-life for manual weight.
    pub manual_half_life: Duration,
    /// Readings older than this contribute nothing; capped at 24 hours.
    pub max_source_age: Duration,
    /// Score required to enter the home state.
    pub enter_home_threshold: f64,
    /// Score below which the home state is considered for leaving (hysteresis gap).
    pub leave_home_threshold: f64,
    /// Score required to enter a named zone.
    pub zone_threshold: f64,
    /// How long the home score must stay below the leave threshold before flipping away
    /// (or into a named zone); capped at 24 hours.
    pub away_confirm_duration: Duration,
    /// GPS accuracy above which readings are strongly discounted.
    pub gps_accuracy_max_m: f64,
}

impl Default for FusionConfig {
    fn default() -> Self {
        Self {
            zones: Vec::new(),
            gps_weight: 0.35,
            wifi_weight: 0.45,
            ble_weight: 0.40,
            manual_weight: 0.85,
            gps_half_life: Duration::from_secs(300),
            wifi_half_life: Duration::from_secs(180),
            ble_half_life: Duration::from_secs(120),
            manual_half_life: Duration::from_secs(3_600),
            max_source_age: Duration::from_secs(900),
            enter_home_threshold: 0.50,
            leave_home_threshold: 0.25,
            zone_threshold: 0.45,
            away_confirm_duration: Duration::from_secs(120),
            gps_accuracy_max_m: 500.0,
        }
    }
}

/// Invalid [`FusionConfig`] value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FusionConfigError {
    #[error("at most 32 zones may be configured")]
    TooManyZones,
    #[error("duplicate zone name '{0}'")]
    DuplicateZone(String),
    #[error("invalid zone '{name}': {reason}")]
    InvalidZone { name: String, reason: String },
    #[error("at most 64 people may be tracked")]
    TooManyPeople,
    #[error("fusion weights must be finite and within [0.0, 1.0]")]
    InvalidWeight,
    #[error("fusion half-lives and max_source_age must be at least one second")]
    InvalidDuration,
    #[error("max_source_age must not exceed 24 hours")]
    MaxSourceAgeTooLarge,
    #[error("away_confirm_duration must not exceed 24 hours")]
    AwayConfirmDurationTooLarge,
    #[error("fusion thresholds must be finite, within [0.0, 1.0] and enter > leave")]
    InvalidThreshold,
    #[error("gps_accuracy_max_m must be finite and > 0")]
    InvalidAccuracyLimit,
}

const MAX_ZONES: usize = crate::geo::MAX_ZONES;

impl FusionConfig {
    /// Validates bounded capacities, weights, durations and thresholds.
    pub fn validate(&self) -> Result<(), FusionConfigError> {
        if self.zones.len() > MAX_ZONES {
            return Err(FusionConfigError::TooManyZones);
        }
        let mut names = BTreeSet::new();
        for zone in &self.zones {
            zone.validate()
                .map_err(|err| FusionConfigError::InvalidZone {
                    name: zone.name.clone(),
                    reason: err.to_string(),
                })?;
            if !names.insert(zone.name.clone()) {
                return Err(FusionConfigError::DuplicateZone(zone.name.clone()));
            }
        }

        for weight in [
            self.gps_weight,
            self.wifi_weight,
            self.ble_weight,
            self.manual_weight,
        ] {
            if !weight.is_finite() || !(0.0..=1.0).contains(&weight) {
                return Err(FusionConfigError::InvalidWeight);
            }
        }

        for duration in [
            self.gps_half_life,
            self.wifi_half_life,
            self.ble_half_life,
            self.manual_half_life,
            self.max_source_age,
        ] {
            if duration.as_secs_f64() < 1.0 {
                return Err(FusionConfigError::InvalidDuration);
            }
        }
        if self.max_source_age > MAX_SOURCE_AGE {
            return Err(FusionConfigError::MaxSourceAgeTooLarge);
        }
        if self.away_confirm_duration > MAX_AWAY_CONFIRM_DURATION {
            return Err(FusionConfigError::AwayConfirmDurationTooLarge);
        }

        for threshold in [
            self.enter_home_threshold,
            self.leave_home_threshold,
            self.zone_threshold,
        ] {
            if !threshold.is_finite() || !(0.0..=1.0).contains(&threshold) {
                return Err(FusionConfigError::InvalidThreshold);
            }
        }
        if self.enter_home_threshold <= self.leave_home_threshold {
            return Err(FusionConfigError::InvalidThreshold);
        }

        if !self.gps_accuracy_max_m.is_finite() || self.gps_accuracy_max_m <= 0.0 {
            return Err(FusionConfigError::InvalidAccuracyLimit);
        }

        Ok(())
    }

    fn base_weight(&self, kind: PresenceSourceKind) -> f64 {
        match kind {
            PresenceSourceKind::Gps => self.gps_weight,
            PresenceSourceKind::Wifi => self.wifi_weight,
            PresenceSourceKind::Ble => self.ble_weight,
            PresenceSourceKind::Manual => self.manual_weight,
        }
    }

    fn half_life_secs(&self, kind: PresenceSourceKind) -> f64 {
        let duration = match kind {
            PresenceSourceKind::Gps => self.gps_half_life,
            PresenceSourceKind::Wifi => self.wifi_half_life,
            PresenceSourceKind::Ble => self.ble_half_life,
            PresenceSourceKind::Manual => self.manual_half_life,
        };
        duration.as_secs_f64().max(1.0)
    }

    /// `max_source_age` as a `chrono` duration, clamped to a non-negative value.
    fn max_age_delta(&self) -> TimeDelta {
        TimeDelta::from_std(self.max_source_age).unwrap_or_else(|_| TimeDelta::zero())
    }

    fn gps_quality(&self, accuracy_m: f64) -> f64 {
        if !accuracy_m.is_finite() || accuracy_m < 0.0 || accuracy_m > GPS_HARD_ACCURACY_M {
            return 0.0;
        }
        let mut factor = 1.0 / (1.0 + (accuracy_m / 100.0).powi(2));
        if accuracy_m > self.gps_accuracy_max_m {
            factor *= GPS_POOR_ACCURACY_FACTOR;
        }
        if factor.is_finite() {
            factor.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }
}

/// Why an untrusted [`PresenceSignal`] was refused by the fusion engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IngestRejection {
    #[error("person is not tracked by this adapter")]
    UnknownPerson,
    #[error("observed_at is more than 60 seconds ahead of the trusted clock")]
    FutureObservedAt,
    #[error("observed_at is older than max_source_age")]
    ObservedAtTooOld,
    #[error("observed_at is not newer than the stored reading for this source")]
    OutOfOrderObservedAt,
}

/// Provenance trust rank: higher is less trusted
/// (`Human < Adapter < LlmDerived < ExternalUntrusted`).
pub fn origin_rank(origin: Origin) -> u8 {
    match origin {
        Origin::Human => 0,
        Origin::PhysicalControl | Origin::Adapter => 1,
        Origin::LlmDerived => 2,
        Origin::ExternalUntrusted => 3,
    }
}

/// Least-trusted provenance seen behind a fused state.
///
/// `worst_origin` starts at [`Origin::Human`] ("nothing seen, nothing tainted") and only
/// ever widens, so monotonic provenance can never be laundered downwards.
#[derive(Debug, Clone, PartialEq)]
pub struct FusionProvenance {
    /// Least-trusted contributing [`Origin`].
    pub worst_origin: Origin,
    /// Causally triggering Event of the least-trusted contributing reading, when known.
    pub trigger: Option<Event>,
}

impl Default for FusionProvenance {
    fn default() -> Self {
        Self {
            worst_origin: Origin::Human,
            trigger: None,
        }
    }
}

impl FusionProvenance {
    /// Records one contributing reading, keeping the least-trusted origin and its trigger.
    fn observe(&mut self, origin: Origin, trigger: Option<&Event>) {
        match origin_rank(origin).cmp(&origin_rank(self.worst_origin)) {
            Ordering::Greater => {
                self.worst_origin = origin;
                self.trigger = trigger.cloned();
            }
            Ordering::Equal if self.trigger.is_none() => {
                self.trigger = trigger.cloned();
            }
            Ordering::Less | Ordering::Equal => {}
        }
    }

    /// Folds another provenance record into this one monotonically.
    fn merge(&mut self, other: &Self) {
        match origin_rank(other.worst_origin).cmp(&origin_rank(self.worst_origin)) {
            Ordering::Greater => *self = other.clone(),
            Ordering::Equal if self.trigger.is_none() && other.trigger.is_some() => {
                self.trigger = other.trigger.clone();
            }
            Ordering::Less | Ordering::Equal => {}
        }
    }

    /// Returns `true` when a contributing reading is less trusted than `own`.
    pub fn is_tainted_beyond(&self, own: Origin) -> bool {
        origin_rank(self.worst_origin) > origin_rank(own)
    }
}

#[derive(Debug, Clone)]
struct StoredReading {
    kind: PresenceSourceKind,
    signal: SignalPayload,
    observed_at: DateTime<Utc>,
    origin: Origin,
    trigger: Option<Event>,
}

#[derive(Debug, Clone)]
struct PersonTrack {
    readings: BTreeMap<String, StoredReading>,
    state: Option<PresenceState>,
    pending_away_since: Option<DateTime<Utc>>,
    provenance: FusionProvenance,
}

impl PersonTrack {
    fn new() -> Self {
        Self {
            readings: BTreeMap::new(),
            state: None,
            pending_away_since: None,
            provenance: FusionProvenance::default(),
        }
    }
}

/// Result of evaluating one person.
#[derive(Debug, Clone, PartialEq)]
pub struct FusionUpdate {
    /// Tracked person slug.
    pub person: String,
    /// Newly fused state.
    pub presence: PresenceState,
    /// `true` when state, zone, room or confidence materially changed.
    pub changed: bool,
    /// Least-trusted provenance of the readings that produced `presence`.
    pub provenance: FusionProvenance,
}

/// House-level aggregate over all tracked people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HouseSnapshot {
    /// At least one person is home.
    pub occupied: bool,
    /// Number of people home.
    pub home_count: usize,
    /// Number of configured people.
    pub tracked_count: usize,
    /// Sorted slugs of people home.
    pub occupants: Vec<String>,
}

impl HouseSnapshot {
    /// Converts this snapshot into the retained `presence.house@1` payload.
    pub fn to_payload(&self, now: DateTime<Utc>) -> crate::schemas::HousePresenceState {
        crate::schemas::HousePresenceState {
            occupied: self.occupied,
            home_count: self.home_count,
            tracked_count: self.tracked_count,
            occupants: self.occupants.clone(),
            updated_at: now,
        }
    }
}

#[derive(Debug, Default)]
struct Scores {
    total_weight: f64,
    raw_weight: f64,
    home: f64,
    away: f64,
    zones: BTreeMap<String, f64>,
    room: Option<String>,
    contributions: Vec<PresenceSourceContribution>,
    last_expiry: Option<DateTime<Utc>>,
    provenance: FusionProvenance,
}

#[derive(Debug)]
struct Decision {
    state: String,
    confidence: f64,
    pending: Option<DateTime<Utc>>,
    room: Option<String>,
}

/// Deterministic multi-source fusion engine over a bounded set of tracked people.
#[derive(Debug, Clone)]
pub struct FusionEngine {
    config: FusionConfig,
    people: BTreeMap<String, PersonTrack>,
    last_eval_at: Option<DateTime<Utc>>,
}

impl FusionEngine {
    /// Creates an engine for `people`, validating the configuration and person cap.
    pub fn new(config: FusionConfig, people: &[String]) -> Result<Self, FusionConfigError> {
        config.validate()?;
        let mut tracks = BTreeMap::new();
        for person in people {
            tracks.insert(person.clone(), PersonTrack::new());
        }
        if tracks.len() > MAX_TRACKED_PEOPLE {
            return Err(FusionConfigError::TooManyPeople);
        }
        Ok(Self {
            config,
            people: tracks,
            last_eval_at: None,
        })
    }

    /// Returns the active fusion configuration.
    pub fn config(&self) -> &FusionConfig {
        &self.config
    }

    /// Returns all tracked person slugs in sorted order.
    pub fn people(&self) -> Vec<String> {
        self.people.keys().cloned().collect()
    }

    /// Returns the last fused state for `person`, if evaluated.
    pub fn presence(&self, person: &str) -> Option<PresenceState> {
        self.people
            .get(person)
            .and_then(|track| track.state.clone())
    }

    /// Returns the monotonic evaluation watermark (never rewinds).
    pub fn last_eval_at(&self) -> Option<DateTime<Utc>> {
        self.last_eval_at
    }

    /// House-level aggregate at the last evaluation.
    pub fn house(&self) -> HouseSnapshot {
        let mut occupants = Vec::new();
        for (person, track) in &self.people {
            if track
                .state
                .as_ref()
                .is_some_and(|state| state.state == "home")
            {
                occupants.push(person.clone());
            }
        }
        HouseSnapshot {
            occupied: !occupants.is_empty(),
            home_count: occupants.len(),
            tracked_count: self.people.len(),
            occupants,
        }
    }

    /// Least-trusted provenance across every person's contributing readings.
    pub fn house_provenance(&self) -> FusionProvenance {
        let mut provenance = FusionProvenance::default();
        for track in self.people.values() {
            provenance.merge(&track.provenance);
        }
        provenance
    }

    /// Stores one validated observation and immediately re-evaluates `person`.
    ///
    /// `trusted_now` comes from the adapter clock, never from the untrusted payload.
    /// `origin` is the authoritative [`Origin`] of the principal that submitted the
    /// reading and `trigger` the causally triggering Event, so provenance can be carried
    /// forward without laundering.
    pub fn ingest(
        &mut self,
        person: &str,
        signal: &PresenceSignal,
        trusted_now: DateTime<Utc>,
        origin: Origin,
        trigger: Option<&Event>,
    ) -> Result<FusionUpdate, IngestRejection> {
        if !self.people.contains_key(person) {
            return Err(IngestRejection::UnknownPerson);
        }
        let now = self.clamp_now(trusted_now);
        let max_age = self.config.max_age_delta();
        let observed_at = signal.observed_at.unwrap_or(now);

        let latest_accept = now
            .checked_add_signed(TimeDelta::seconds(MAX_FUTURE_OBSERVED_AT_SECS))
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        if observed_at > latest_accept {
            return Err(IngestRejection::FutureObservedAt);
        }
        let oldest_accept = now
            .checked_sub_signed(max_age)
            .unwrap_or(DateTime::<Utc>::MIN_UTC);
        if observed_at < oldest_accept {
            return Err(IngestRejection::ObservedAtTooOld);
        }

        let explicit_observed_at = signal.observed_at.is_some();
        let source_id = signal.source_id.clone();
        let kind = source_kind(&signal.signal);
        let track = self
            .people
            .get_mut(person)
            .ok_or(IngestRejection::UnknownPerson)?;

        if let Some(existing) = track.readings.get(&source_id) {
            // A reading can never move a source's observation time backwards: an explicit
            // timestamp must be strictly newer, and an implicit one is only allowed to tie
            // (two signals inside the same millisecond).
            let replayed = if explicit_observed_at {
                observed_at <= existing.observed_at
            } else {
                observed_at < existing.observed_at
            };
            if replayed {
                return Err(IngestRejection::OutOfOrderObservedAt);
            }
        }

        if !track.readings.contains_key(&source_id)
            && track.readings.len() >= MAX_SOURCES_PER_PERSON
        {
            let oldest = track
                .readings
                .iter()
                .min_by_key(|(_, reading)| reading.observed_at)
                .map(|(source_id, _)| source_id.clone());
            if let Some(oldest) = oldest {
                track.readings.remove(&oldest);
            }
        }
        track.readings.insert(
            source_id,
            StoredReading {
                kind,
                signal: signal.signal.clone(),
                observed_at,
                origin,
                trigger: trigger.cloned(),
            },
        );

        self.evaluate_track(person, now)
            .ok_or(IngestRejection::UnknownPerson)
    }

    /// Re-evaluates one person at `now` without adding an observation.
    pub fn evaluate(&mut self, person: &str, now: DateTime<Utc>) -> Option<FusionUpdate> {
        let now = self.clamp_now(now);
        self.evaluate_track(person, now)
    }

    /// Re-evaluates every tracked person at `now` in sorted order.
    ///
    /// A tick that reports a time earlier than the previous evaluation is clamped forward,
    /// so expired readings can never be resurrected by a rewound clock.
    pub fn evaluate_all(&mut self, now: DateTime<Utc>) -> Vec<FusionUpdate> {
        let now = self.clamp_now(now);
        let people = self.people();
        let mut updates = Vec::with_capacity(people.len());
        for person in people {
            if let Some(update) = self.evaluate_track(&person, now) {
                updates.push(update);
            }
        }
        updates
    }

    /// Advances the monotonic evaluation watermark and returns the time to evaluate at.
    fn clamp_now(&mut self, candidate: DateTime<Utc>) -> DateTime<Utc> {
        let now = match self.last_eval_at {
            Some(previous) if previous > candidate => previous,
            _ => candidate,
        };
        self.last_eval_at = Some(now);
        now
    }

    fn evaluate_track(&mut self, person: &str, now: DateTime<Utc>) -> Option<FusionUpdate> {
        let config = &self.config;
        let track = self.people.get_mut(person)?;
        let previous = track.state.clone();
        let scores = compute_scores(config, &track.readings, now);
        let decision = decide(
            config,
            previous.as_ref(),
            track.pending_away_since,
            &scores,
            now,
        );

        let presence = build_presence(&decision, &scores, now);
        let changed = previous.as_ref().is_none_or(|prev| {
            prev.state != presence.state
                || prev.zone != presence.zone
                || prev.room != presence.room
                || (prev.confidence - presence.confidence).abs() > CONFIDENCE_EPSILON
        });

        track.pending_away_since = decision.pending;
        track.state = Some(presence.clone());
        track.provenance = scores.provenance;

        Some(FusionUpdate {
            person: person.to_string(),
            presence,
            changed,
            provenance: track.provenance.clone(),
        })
    }
}

fn source_kind(signal: &SignalPayload) -> PresenceSourceKind {
    match signal {
        SignalPayload::Gps { .. } => PresenceSourceKind::Gps,
        SignalPayload::Wifi { .. } => PresenceSourceKind::Wifi,
        SignalPayload::Ble { .. } => PresenceSourceKind::Ble,
        SignalPayload::Manual { .. } => PresenceSourceKind::Manual,
    }
}

fn normalized(vote: f64, total: f64) -> f64 {
    if total > 0.0 && vote.is_finite() && total.is_finite() {
        (vote / total).clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn compute_scores(
    config: &FusionConfig,
    readings: &BTreeMap<String, StoredReading>,
    now: DateTime<Utc>,
) -> Scores {
    let mut scores = Scores::default();
    let mut best_room: Option<(String, f64, DateTime<Utc>)> = None;
    let max_age_secs = config.max_source_age.as_secs_f64();
    let max_age = config.max_age_delta();

    for (source_id, reading) in readings {
        // Checked on purpose: an extreme `observed_at` must never panic the fusion engine.
        let expiry = reading
            .observed_at
            .checked_add_signed(max_age)
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        scores.last_expiry = Some(
            scores
                .last_expiry
                .map_or(expiry, |current| current.max(expiry)),
        );

        let age_secs = (now - reading.observed_at).num_milliseconds().max(0) as f64 / 1000.0;
        if !age_secs.is_finite() || age_secs > max_age_secs {
            continue;
        }

        let decay = 0.5_f64.powf(age_secs / config.half_life_secs(reading.kind));
        let quality = match (&reading.kind, &reading.signal) {
            (PresenceSourceKind::Gps, SignalPayload::Gps { accuracy_m, .. }) => {
                config.gps_quality(*accuracy_m)
            }
            _ => 1.0,
        };
        let effective = config.base_weight(reading.kind) * quality * decay;
        if !effective.is_finite() || effective <= 0.0 {
            continue;
        }

        scores.total_weight += effective;
        scores.raw_weight += config.base_weight(reading.kind) * quality;
        scores
            .provenance
            .observe(reading.origin, reading.trigger.as_ref());

        let reported_state = apply_vote(config, &mut scores, reading, effective, &mut best_room);

        scores.contributions.push(PresenceSourceContribution {
            source_id: source_id.clone(),
            kind: reading.kind,
            reported_state,
            effective_weight: effective,
            age_secs,
            detail: detail_for(&reading.signal),
        });
    }

    if !scores.total_weight.is_finite() || scores.total_weight < 0.0 {
        scores.total_weight = 0.0;
    }
    if !scores.raw_weight.is_finite() || scores.raw_weight < 0.0 {
        scores.raw_weight = 0.0;
    }
    scores.room = best_room.map(|(room, _, _)| room);
    scores
}

fn apply_vote(
    config: &FusionConfig,
    scores: &mut Scores,
    reading: &StoredReading,
    effective: f64,
    best_room: &mut Option<(String, f64, DateTime<Utc>)>,
) -> String {
    match &reading.signal {
        SignalPayload::Gps {
            lat,
            lon,
            accuracy_m,
            ..
        } => match match_zone(&config.zones, *lat, *lon, *accuracy_m) {
            Some((zone, _)) if zone.name == "home" => {
                scores.home += effective;
                "home".to_string()
            }
            Some((zone, _)) => {
                let name = zone.name.clone();
                *scores.zones.entry(name.clone()).or_insert(0.0) += effective;
                format!("zone:{name}")
            }
            None => {
                scores.away += effective;
                "away".to_string()
            }
        },
        SignalPayload::Wifi { connected, .. } => {
            if *connected {
                scores.home += effective;
                "home".to_string()
            } else {
                scores.away += effective * WIFI_NEGATIVE_FACTOR;
                "away".to_string()
            }
        }
        SignalPayload::Ble { detected, room, .. } => {
            if *detected {
                scores.home += effective;
                let newer = best_room.as_ref().is_none_or(|(_, weight, observed)| {
                    effective > *weight
                        || ((effective - *weight).abs() < f64::EPSILON
                            && reading.observed_at > *observed)
                });
                if newer {
                    *best_room = Some((room.clone(), effective, reading.observed_at));
                }
                "home".to_string()
            } else {
                scores.away += effective * BLE_NEGATIVE_FACTOR;
                "away".to_string()
            }
        }
        SignalPayload::Manual { state } => {
            if state == "home" {
                scores.home += effective;
            } else if state == "away" {
                scores.away += effective;
            } else if let Some(name) = state.strip_prefix("zone:") {
                if is_valid_zone_token(name) {
                    *scores.zones.entry(name.to_string()).or_insert(0.0) += effective;
                } else {
                    scores.away += effective;
                }
            } else {
                scores.away += effective;
            }
            state.clone()
        }
    }
}

fn detail_for(signal: &SignalPayload) -> Option<String> {
    match signal {
        SignalPayload::Gps { accuracy_m, .. } => Some(format!("gps accuracy={accuracy_m:.0}m")),
        SignalPayload::Wifi { connected, .. } => Some(if *connected {
            "wifi associated".to_string()
        } else {
            "wifi disconnected".to_string()
        }),
        SignalPayload::Ble { detected, room, .. } => {
            Some(format!("ble room={room} detected={detected}"))
        }
        SignalPayload::Manual { .. } => None,
    }
}

fn best_zone(scores: &Scores) -> Option<(&str, f64)> {
    if scores.total_weight <= 0.0 {
        return None;
    }
    let mut best: Option<(&str, f64)> = None;
    for (name, vote) in &scores.zones {
        let score = normalized(*vote, scores.total_weight);
        let replace = match best {
            None => true,
            Some((best_name, best_score)) => {
                score > best_score || (score == best_score && name.as_str() < best_name)
            }
        };
        if replace {
            best = Some((name.as_str(), score));
        }
    }
    best
}

fn decide(
    config: &FusionConfig,
    previous: Option<&PresenceState>,
    pending: Option<DateTime<Utc>>,
    scores: &Scores,
    now: DateTime<Utc>,
) -> Decision {
    let total = scores.total_weight;
    let home_score = normalized(scores.home, total);
    let away_score = normalized(scores.away, total);
    let zone = best_zone(scores);
    let current = previous.map(|state| state.state.as_str()).unwrap_or("away");
    let freshness = if scores.raw_weight > 0.0 {
        (total / scores.raw_weight).clamp(0.0, 1.0)
    } else {
        0.0
    };

    if current == "home" {
        if home_score >= config.leave_home_threshold {
            return Decision {
                state: "home".to_string(),
                confidence: home_score * freshness,
                pending: None,
                room: scores.room.clone(),
            };
        }

        // Leaving home — either to `away` or into a named zone — waits out the same
        // confirmation dwell, so one GPS bounce into another zone cannot flip
        // `home -> zone:<name>` instantaneously.
        let dwell_base = if total <= 0.0 {
            scores.last_expiry.unwrap_or(now).min(now)
        } else {
            now
        };
        let dwell_start = pending.unwrap_or(dwell_base);
        let dwell_elapsed = now
            .signed_duration_since(dwell_start)
            .num_milliseconds()
            .max(0) as f64
            / 1000.0;

        if dwell_elapsed >= config.away_confirm_duration.as_secs_f64().max(0.0) {
            if let Some((name, score)) = zone {
                if score >= config.zone_threshold {
                    return Decision {
                        state: format!("zone:{name}"),
                        confidence: score * freshness,
                        pending: None,
                        room: None,
                    };
                }
            }
            return Decision {
                state: "away".to_string(),
                confidence: away_score * freshness,
                pending: None,
                room: None,
            };
        }

        return Decision {
            state: "home".to_string(),
            confidence: home_score * freshness,
            pending: Some(dwell_start),
            room: scores.room.clone(),
        };
    }

    if home_score >= config.enter_home_threshold {
        return Decision {
            state: "home".to_string(),
            confidence: home_score * freshness,
            pending: None,
            room: scores.room.clone(),
        };
    }

    if let Some((name, score)) = zone {
        if score >= config.zone_threshold {
            return Decision {
                state: format!("zone:{name}"),
                confidence: score * freshness,
                pending: None,
                room: None,
            };
        }
    }

    Decision {
        state: "away".to_string(),
        confidence: away_score * freshness,
        pending: None,
        room: None,
    }
}

fn build_presence(decision: &Decision, scores: &Scores, now: DateTime<Utc>) -> PresenceState {
    let zone = if decision.state == "home" {
        Some("home".to_string())
    } else {
        decision.state.strip_prefix("zone:").map(str::to_string)
    };
    let room = if decision.state == "home" {
        decision.room.clone()
    } else {
        None
    };
    PresenceState {
        state: decision.state.clone(),
        zone,
        room,
        confidence: decision.confidence,
        sources: scores.contributions.clone(),
        updated_at: now,
    }
    .clamped()
}

/// Returns `true` when `state` is a canonical presence string.
pub fn is_canonical_state(state: &str) -> bool {
    is_valid_presence_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_time() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2030-01-01T00:00:00Z")
            .expect("static timestamp")
            .with_timezone(&Utc)
    }

    fn config() -> FusionConfig {
        FusionConfig {
            zones: vec![
                ZoneConfig::new("home", 37.7749, -122.4194, 150.0).expect("valid zone"),
                ZoneConfig::new("work", 37.8049, -122.4194, 150.0).expect("valid zone"),
            ],
            ..FusionConfig::default()
        }
    }

    fn engine() -> FusionEngine {
        FusionEngine::new(config(), &["alice".to_string()]).expect("valid engine")
    }

    fn gps(source: &str, lat: f64, lon: f64, at: DateTime<Utc>) -> PresenceSignal {
        PresenceSignal {
            source_id: source.to_string(),
            observed_at: Some(at),
            signal: SignalPayload::Gps {
                lat,
                lon,
                accuracy_m: 15.0,
                zone_hint: None,
            },
        }
    }

    fn wifi(connected: bool, at: DateTime<Utc>) -> PresenceSignal {
        PresenceSignal {
            source_id: "unifi_wifi".to_string(),
            observed_at: Some(at),
            signal: SignalPayload::Wifi {
                connected,
                bssid: None,
                ssid: None,
            },
        }
    }

    fn ingest(
        engine: &mut FusionEngine,
        signal: &PresenceSignal,
        now: DateTime<Utc>,
    ) -> Result<FusionUpdate, IngestRejection> {
        engine.ingest("alice", signal, now, Origin::Adapter, None)
    }

    #[test]
    fn single_far_gps_signal_never_flips_home() {
        let mut engine = engine();
        let now = base_time();
        ingest(&mut engine, &wifi(true, now), now).expect("tracked person");
        let update = ingest(&mut engine, &gps("phone_gps", 37.7749, -122.4194, now), now)
            .expect("tracked person");
        assert_eq!(update.presence.state, "home");

        let later = now + TimeDelta::seconds(1);
        let bounce = gps("phone_gps", 37.8749, -122.4194, later);
        let update = ingest(&mut engine, &bounce, later).expect("tracked person");
        assert_eq!(update.presence.state, "home");
        assert!(update.presence.confidence > 0.0);
        assert!(update.presence.confidence < 1.0);
    }

    #[test]
    fn stale_sources_expire_after_max_age_and_dwell() {
        let mut engine = engine();
        let now = base_time();
        ingest(&mut engine, &wifi(true, now), now).expect("tracked person");

        let later = now + TimeDelta::seconds(800);
        let update = engine.evaluate("alice", later).expect("tracked person");
        assert_eq!(update.presence.state, "home");
        assert!(update.presence.confidence < 0.2);

        let expired = now + TimeDelta::seconds(1_100);
        let update = engine.evaluate("alice", expired).expect("tracked person");
        assert_eq!(update.presence.state, "away");
        assert_eq!(update.presence.confidence, 0.0);
        assert!(update.presence.sources.is_empty());
    }

    #[test]
    fn zone_enters_and_ble_sets_room_at_home() {
        let mut engine = engine();
        let now = base_time();
        let update = ingest(&mut engine, &gps("phone_gps", 37.8049, -122.4194, now), now)
            .expect("tracked person");
        assert_eq!(update.presence.state, "zone:work");
        assert_eq!(update.presence.zone.as_deref(), Some("work"));

        let later = now + TimeDelta::seconds(30);
        ingest(
            &mut engine,
            &gps("phone_gps", 37.7749, -122.4194, later),
            later,
        )
        .expect("tracked person");
        let ble = PresenceSignal {
            source_id: "office_ble".to_string(),
            observed_at: Some(later),
            signal: SignalPayload::Ble {
                detected: true,
                room: "office".to_string(),
                rssi: Some(-58),
            },
        };
        let update = ingest(&mut engine, &ble, later).expect("tracked person");
        assert_eq!(update.presence.state, "home");
        assert_eq!(update.presence.room.as_deref(), Some("office"));
    }

    #[test]
    fn unknown_people_are_never_created() {
        let mut engine = engine();
        let now = base_time();
        assert_eq!(
            engine.ingest("mallory", &wifi(true, now), now, Origin::Adapter, None),
            Err(IngestRejection::UnknownPerson)
        );
        assert_eq!(engine.people(), vec!["alice".to_string()]);
    }

    #[test]
    fn config_rejects_unbounded_durations() {
        let too_long = FusionConfig {
            max_source_age: MAX_SOURCE_AGE + Duration::from_secs(1),
            ..FusionConfig::default()
        };
        assert_eq!(
            too_long.validate(),
            Err(FusionConfigError::MaxSourceAgeTooLarge)
        );

        let too_long = FusionConfig {
            away_confirm_duration: MAX_AWAY_CONFIRM_DURATION + Duration::from_secs(1),
            ..FusionConfig::default()
        };
        assert_eq!(
            too_long.validate(),
            Err(FusionConfigError::AwayConfirmDurationTooLarge)
        );

        assert!(FusionConfig::default().validate().is_ok());
        assert!(FusionEngine::new(too_long, &["alice".to_string()]).is_err());
    }

    #[test]
    fn extreme_observed_at_is_rejected_without_panicking() {
        let mut fusion = engine();
        let now = base_time();
        // The audit vector, parsed exactly as serde would: a signed six-digit year.
        let extreme: DateTime<Utc> = "+262142-12-31T23:59:59Z"
            .parse()
            .expect("chrono accepts signed years");
        let signal = gps("phone_gps", 37.7749, -122.4194, extreme);
        assert_eq!(
            ingest(&mut fusion, &signal, now),
            Err(IngestRejection::FutureObservedAt)
        );
        assert_eq!(fusion.last_eval_at(), Some(now));

        // Even if a reading somehow carries the maximum representable timestamp, expiry
        // arithmetic is checked and never panics.
        let mut far = engine();
        let far_now = DateTime::<Utc>::MAX_UTC;
        let mut signal = wifi(true, far_now);
        signal.observed_at = None;
        let update = ingest(&mut far, &signal, far_now).expect("reading stored");
        assert!(update.presence.updated_at <= DateTime::<Utc>::MAX_UTC);
    }

    #[test]
    fn future_dated_observed_at_is_rejected() {
        let mut engine = engine();
        let now = base_time();
        let ahead = now + TimeDelta::seconds(MAX_FUTURE_OBSERVED_AT_SECS + 60);
        assert_eq!(
            ingest(&mut engine, &wifi(true, ahead), now),
            Err(IngestRejection::FutureObservedAt)
        );
        assert!(engine.presence("alice").is_none());

        // Inside the tolerance it is accepted.
        let slight = now + TimeDelta::seconds(MAX_FUTURE_OBSERVED_AT_SECS - 1);
        assert!(ingest(&mut engine, &wifi(true, slight), now).is_ok());
    }

    #[test]
    fn ancient_observed_at_is_rejected() {
        let mut engine = engine();
        let now = base_time();
        let stale = now - TimeDelta::seconds(901);
        assert_eq!(
            ingest(&mut engine, &wifi(true, stale), now),
            Err(IngestRejection::ObservedAtTooOld)
        );
    }

    #[test]
    fn older_observed_at_cannot_overwrite_a_newer_reading() {
        let mut engine = engine();
        let now = base_time();
        let home = ingest(&mut engine, &gps("phone_gps", 37.7749, -122.4194, now), now)
            .expect("tracked person");
        assert_eq!(home.presence.state, "home");

        // A stale replay of the same source must not win.
        let replay = gps(
            "phone_gps",
            37.8749,
            -122.4194,
            now - TimeDelta::seconds(30),
        );
        assert_eq!(
            ingest(&mut engine, &replay, now),
            Err(IngestRejection::OutOfOrderObservedAt)
        );
        let replay = gps("phone_gps", 37.8749, -122.4194, now);
        assert_eq!(
            ingest(&mut engine, &replay, now),
            Err(IngestRejection::OutOfOrderObservedAt)
        );

        let state = engine.presence("alice").expect("state stored");
        assert_eq!(state.state, "home");
        assert_eq!(state.sources.len(), 1);
    }

    #[test]
    fn implicit_observed_at_may_tie_with_the_stored_reading() {
        let mut engine = engine();
        let now = base_time();
        let mut signal = wifi(true, now);
        signal.observed_at = None;
        ingest(&mut engine, &signal, now).expect("first reading");
        // Two signals in the same millisecond both count as "now".
        ingest(&mut engine, &signal, now).expect("second reading in the same millisecond");
        assert_eq!(engine.presence("alice").expect("state").state, "home");
    }

    #[test]
    fn backward_evaluation_time_never_rewinds_or_resurrects_readings() {
        let mut engine = engine();
        let now = base_time();
        ingest(&mut engine, &wifi(true, now), now).expect("tracked person");

        let forward = now + TimeDelta::seconds(1_100);
        let updates = engine.evaluate_all(forward);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].presence.state, "away");
        assert_eq!(updates[0].presence.updated_at, forward);

        // A rewound tick (the clock moved backwards) must not revive the expired reading.
        let backward = now + TimeDelta::seconds(10);
        let updates = engine.evaluate_all(backward);
        assert_eq!(updates[0].presence.state, "away");
        assert_eq!(updates[0].presence.updated_at, forward);
        assert!(updates[0].presence.sources.is_empty());
        assert_eq!(engine.last_eval_at(), Some(forward));
    }

    #[test]
    fn backward_trusted_now_never_rewinds_a_stored_state() {
        let mut engine = engine();
        let now = base_time();
        ingest(&mut engine, &wifi(true, now), now).expect("tracked person");
        let later = now + TimeDelta::seconds(60);
        let update = engine.evaluate("alice", later).expect("tracked person");
        assert_eq!(update.presence.updated_at, later);

        let rewound = engine.evaluate("alice", now).expect("tracked person");
        assert_eq!(rewound.presence.updated_at, later);
    }

    #[test]
    fn home_to_zone_transition_waits_for_the_away_confirm_dwell() {
        let mut engine = engine();
        let now = base_time();
        let update = ingest(&mut engine, &gps("phone_gps", 37.7749, -122.4194, now), now)
            .expect("tracked person");
        assert_eq!(update.presence.state, "home");

        // One GPS fix inside `work` alone must not instantly flip home -> zone:work.
        let bounce = now + TimeDelta::seconds(5);
        let update = ingest(
            &mut engine,
            &gps("phone_gps", 37.8049, -122.4194, bounce),
            bounce,
        )
        .expect("tracked person");
        assert_eq!(update.presence.state, "home");

        // After the dwell the zone is accepted.
        let settled = bounce + TimeDelta::seconds(130);
        let update = engine.evaluate("alice", settled).expect("tracked person");
        assert_eq!(update.presence.state, "zone:work");
        assert_eq!(update.presence.zone.as_deref(), Some("work"));
    }

    #[test]
    fn provenance_keeps_the_least_trusted_origin() {
        let mut engine = engine();
        let now = base_time();
        engine
            .ingest(
                "alice",
                &wifi(true, now),
                now,
                Origin::ExternalUntrusted,
                None,
            )
            .expect("tracked person");
        let update = ingest(&mut engine, &gps("phone_gps", 37.7749, -122.4194, now), now)
            .expect("tracked person");
        assert_eq!(update.provenance.worst_origin, Origin::ExternalUntrusted);
        assert!(update.provenance.is_tainted_beyond(Origin::Adapter));

        let house = engine.house_provenance();
        assert_eq!(house.worst_origin, Origin::ExternalUntrusted);
    }
}
