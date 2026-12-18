//! Stateful energy accumulator: trapezoidal `power@1` accumulation and `energy@1` metering.
//!
//! The tracker is deliberately small and boring: it keeps a bounded map of sources,
//! integrates each admitted sample against the previous one, prices grid energy with
//! [`TariffSchedule::split_interval`], and keeps the taint flags of everything it ever
//! consumed so an emitted summary can never look trusted after an untrusted reading.

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Datelike, Duration, Utc};
use serde::{Deserialize, Serialize};
use wrath_adapter_flow::{offset_changes, HomeZone};
use wrath_adapter_sdk::wrath_core::{Path, Provenance};
use wrath_adapter_sdk::SdkResult;

use crate::schemas::{EnergyPrice, EnergyRole, EnergySummary, SourceTotals, TierTotals};
use crate::tariff::{TariffSchedule, TariffSegment, TariffTier, MAX_TARIFF_SPLITS};
use crate::EnergyConfig;

pub(crate) const MAX_PRICES: usize = 512;

/// Upper bound on the number of distinct sources tracked by one [`EnergyTracker`].
pub const MAX_TRACKED_SOURCES: usize = 256;

/// Default maximum interval, in seconds, across which a power sample is integrated.
pub const DEFAULT_MAX_GAP_SECS: i64 = 3_600;

/// Earliest year a reading timestamp may carry.
pub const MIN_TIMESTAMP_YEAR: i32 = 1970;

/// Latest year a reading timestamp may carry.
pub const MAX_TIMESTAMP_YEAR: i32 = 2_100;

/// Default ceiling on the magnitude of a single `power@1` reading (10 MW).
pub const DEFAULT_MAX_ABS_WATTS: f64 = 10_000_000.0;

/// Default ceiling on the energy one single reading may contribute (1 GWh).
pub const DEFAULT_MAX_DELTA_KWH: f64 = 1_000_000.0;

/// Hard ceiling on the absolute value of any `energy@1` counter reading.
pub const ABSOLUTE_MAX_KWH: f64 = 1_000_000_000_000.0;

/// Default backfill window, in seconds, accepted by the bus-level timestamp guard.
pub const DEFAULT_MAX_BACKFILL_SECS: i64 = 7 * 86_400;

/// Default tolerance, in seconds, for a reading dated slightly ahead of the clock.
pub const DEFAULT_MAX_FUTURE_SKEW_SECS: i64 = 300;

/// Errors produced while admitting or integrating a reading.
///
/// Every variant is a rejection: the tracker state is never partially updated.
#[derive(Debug, Clone, PartialEq)]
pub enum EnergyError {
    InvalidReading(String),
    /// A `power@1` reading was NaN or infinite.
    NonFinitePower { source: String },
    /// An unsigned role received a negative `power@1` reading.
    NegativePower {
        source: String,
        role: EnergyRole,
        watts: f64,
    },
    /// An `energy@1` reading was NaN or infinite.
    NonFiniteEnergy { source: String },
    /// An `energy@1` reading was negative.
    NegativeEnergy { source: String },
    /// A signed role was used for an unsigned `energy@1` counter.
    SignedRoleEnergyReading { role: EnergyRole },
    /// A source changed role while it was being tracked.
    RoleConflict {
        source: String,
        existing: EnergyRole,
        incoming: EnergyRole,
    },
    /// A reading's timestamp lies outside [`MIN_TIMESTAMP_YEAR`]`..=`[`MAX_TIMESTAMP_YEAR`].
    TimestampOutOfRange { year: i32 },
    /// A reading's timestamp is too far from the bus clock to be admitted.
    TimestampSkew { timestamp: DateTime<Utc> },
    /// A reading or a derived total exceeded a configured magnitude bound.
    OutOfRange {
        field: &'static str,
        value: f64,
        limit: f64,
    },
    /// The [`MAX_TRACKED_SOURCES`] budget is exhausted.
    TooManySources { limit: usize },
}

impl fmt::Display for EnergyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonFinitePower { source } => {
                write!(f, "non-finite power reading from source '{source}'")
            }
            Self::NegativePower {
                source,
                role,
                watts,
            } => write!(
                f,
                "negative power {watts} W rejected for unsigned role '{}' from source '{source}'",
                role.as_str()
            ),
            Self::NonFiniteEnergy { source } => {
                write!(f, "non-finite energy reading from source '{source}'")
            }
            Self::NegativeEnergy { source } => {
                write!(f, "negative energy reading from source '{source}'")
            }
            Self::SignedRoleEnergyReading { role } => write!(
                f,
                "signed role '{}' cannot price an unsigned energy@1 reading",
                role.as_str()
            ),
            Self::RoleConflict {
                source,
                existing,
                incoming,
            } => write!(
                f,
                "source '{source}' is tracked as '{}' but reported '{}'",
                existing.as_str(),
                incoming.as_str()
            ),
            Self::TooManySources { limit } => {
                write!(f, "the tracked source budget of {limit} is exhausted")
            }
            Self::TimestampOutOfRange { year } => write!(
                f,
                "timestamp year {year} is outside the supported {MIN_TIMESTAMP_YEAR}..={MAX_TIMESTAMP_YEAR} window"
            ),
            Self::TimestampSkew { timestamp } => {
                write!(f, "timestamp {timestamp} is too far from the bus clock")
            }
            Self::OutOfRange {
                field,
                value,
                limit,
            } => write!(f, "{field} value {value} exceeds the supported limit {limit}"),
            Self::InvalidReading(msg) => write!(f, "invalid energy reading: {msg}"),
        }
    }
}

impl std::error::Error for EnergyError {}

/// How a source's energy is accumulated once it has been seen.
///
/// A source starts in [`SourceIntegrationMode::PowerIntegrated`]: its `power@1`
/// readings are trapezoidally integrated. The first accepted `energy@1` reading
/// promotes it to [`SourceIntegrationMode::EnergyCounter`], because a meter counter is
/// a direct measurement and is more accurate than integrating sampled power. From then
/// on the same Path's `power@1` readings only refresh live telemetry (`last_watts`,
/// `samples`) and never contribute kWh or cost, so a meter that emits both Schemas is
/// counted exactly once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceIntegrationMode {
    /// `power@1` readings are trapezoidally integrated and priced.
    PowerIntegrated,
    /// An `energy@1` counter is authoritative; `power@1` is telemetry only.
    EnergyCounter,
}

// Preserve the charged interval through promotion: a delayed counter may
// overlap power already priced, even after a checkpoint and restart.
#[derive(Debug, Clone, Copy)]
struct PowerSample {
    watts: f64,
    ts: DateTime<Utc>,
    integrated_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy)]
enum EnergyReading {
    Delta,
    Cumulative(f64),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(try_from = "SourceWire", into = "SourceWire")]
enum SourceState {
    Unseen,
    Power(PowerSample),
    Counter {
        last_energy_ts: DateTime<Utc>,
        reading: EnergyReading,
        last_power: Option<PowerSample>,
    },
}

impl SourceState {
    fn power(self) -> Option<PowerSample> {
        match self {
            Self::Unseen => None,
            Self::Power(sample) => Some(sample),
            Self::Counter { last_power, .. } => last_power,
        }
    }

    fn mode(self) -> SourceIntegrationMode {
        match self {
            Self::Counter { .. } => SourceIntegrationMode::EnergyCounter,
            _ => SourceIntegrationMode::PowerIntegrated,
        }
    }

    fn energy_ts(self) -> Option<DateTime<Utc>> {
        match self {
            Self::Counter { last_energy_ts, .. } => Some(last_energy_ts),
            _ => None,
        }
    }

    fn cumulative(self) -> Option<f64> {
        match self {
            Self::Counter {
                reading: EnergyReading::Cumulative(kwh),
                ..
            } => Some(kwh),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct SourceWire {
    mode: SourceIntegrationMode,
    last_watts: Option<f64>,
    last_ts: Option<DateTime<Utc>>,
    integrated_until: Option<DateTime<Utc>>,
    last_energy_ts: Option<DateTime<Utc>>,
    last_cumulative_kwh: Option<f64>,
}

impl TryFrom<SourceWire> for SourceState {
    type Error = &'static str;
    fn try_from(w: SourceWire) -> Result<Self, Self::Error> {
        let last_power = match (w.last_watts, w.last_ts, w.integrated_until) {
            (None, None, None) => None,
            (Some(watts), Some(ts), integrated_until) if integrated_until <= Some(ts) => {
                Some(PowerSample {
                    watts,
                    ts,
                    integrated_until,
                })
            }
            _ => return Err("inconsistent power sample"),
        };
        match (w.mode, w.last_energy_ts, w.last_cumulative_kwh) {
            (SourceIntegrationMode::PowerIntegrated, None, None) => {
                Ok(last_power.map_or(Self::Unseen, Self::Power))
            }
            (SourceIntegrationMode::EnergyCounter, Some(last_energy_ts), baseline) => {
                Ok(Self::Counter {
                    last_energy_ts,
                    last_power,
                    reading: baseline.map_or(EnergyReading::Delta, EnergyReading::Cumulative),
                })
            }
            _ => Err("inconsistent energy counter"),
        }
    }
}

impl From<SourceState> for SourceWire {
    fn from(state: SourceState) -> Self {
        let power = state.power();
        Self {
            mode: state.mode(),
            last_watts: power.map(|p| p.watts),
            last_ts: power.map(|p| p.ts),
            integrated_until: power.and_then(|p| p.integrated_until),
            last_energy_ts: state.energy_ts(),
            last_cumulative_kwh: state.cumulative(),
        }
    }
}

/// Internal per-source accumulator.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrackedSource {
    role: EnergyRole,
    #[serde(flatten)]
    state: SourceState,
    kwh_in: f64,
    kwh_out: f64,
    samples: u64,
}

impl TrackedSource {
    fn new(role: EnergyRole) -> Self {
        Self {
            role,
            state: SourceState::Unseen,
            kwh_in: 0.0,
            kwh_out: 0.0,
            samples: 0,
        }
    }

    fn totals(&self) -> SourceTotals {
        SourceTotals {
            role: self.role,
            last_watts: self.state.power().map(|p| finite_or_zero(p.watts)),
            kwh_in: finite_or_zero(self.kwh_in),
            kwh_out: finite_or_zero(self.kwh_out),
            samples: self.samples,
        }
    }
}

/// Accumulates `power@1` and `energy@1` readings into exact energy and money totals.
///
/// Accumulation is trapezoidal: each admitted sample pair contributes
/// `0.5 * (w0 + w1) * dt / 3_600_000` kWh, split at every tariff boundary so each
/// sub-segment is priced at its own tier. Inputs that cannot be trusted numerically
/// (non-finite, negative for unsigned roles, non-monotonic, stale beyond the gap
/// budget) are rejected or skipped without touching the accumulated totals.
///
/// A source that emits both `power@1` and `energy@1` is counted **once**: the first
/// accepted `energy@1` reading switches it to [`SourceIntegrationMode::EnergyCounter`]
/// and later `power@1` readings only refresh live telemetry.
///
/// Every admitted reading must carry a timestamp inside
/// [`MIN_TIMESTAMP_YEAR`]`..=`[`MAX_TIMESTAMP_YEAR`]; anything else is rejected with
/// [`EnergyError::TimestampOutOfRange`] before any state is touched, so an extreme
/// instant can never panic the date arithmetic.
#[derive(Debug, Clone)]
pub struct EnergyTracker {
    tariff: TariffSchedule,
    max_gap_secs: i64,
    max_abs_watts: f64,
    max_delta_kwh: f64,
    pub(crate) zone: Option<HomeZone>,
    pub(crate) daily_precedence: Vec<String>,
    ledger: Ledger,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Ledger {
    prices: BTreeMap<DateTime<Utc>, EnergyPrice>,
    sources: BTreeMap<String, TrackedSource>,
    grid_import_kwh: f64,
    grid_export_kwh: f64,
    solar_kwh: f64,
    battery_charge_kwh: f64,
    battery_discharge_kwh: f64,
    ev_charge_kwh: f64,
    import_cost: f64,
    export_credit: f64,
    tier_breakdown: BTreeMap<String, TierTotals>,
    window_start: Option<DateTime<Utc>>,
    updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    daily: crate::daily::DailyLedger,
    tainted_by_external: bool,
    llm_derived: bool,
}

#[derive(Serialize, Deserialize)]
struct Checkpoint<T> {
    version: u8,
    currency: String,
    zone: Option<String>,
    offset: Option<i32>,
    price_source: Option<Path>,
    ledger: T,
}

impl EnergyTracker {
    /// Creates an empty tracker for `tariff` with a stale-gap budget of `max_gap_secs`.
    pub fn new(tariff: TariffSchedule, max_gap_secs: i64) -> Self {
        Self {
            tariff,
            max_gap_secs,
            max_abs_watts: DEFAULT_MAX_ABS_WATTS,
            max_delta_kwh: DEFAULT_MAX_DELTA_KWH,
            zone: None,
            daily_precedence: Vec::new(),
            ledger: Ledger::default(),
        }
    }

    /// Overrides the magnitude bounds applied to every admitted reading.
    ///
    /// A non-finite or non-positive bound is ignored in favour of the documented
    /// default, so a configuration mistake can never disable the guard.
    pub fn with_limits(mut self, max_abs_watts: f64, max_delta_kwh: f64) -> Self {
        self.max_abs_watts = sanitize_limit(max_abs_watts, DEFAULT_MAX_ABS_WATTS);
        self.max_delta_kwh = sanitize_limit(max_delta_kwh, DEFAULT_MAX_DELTA_KWH);
        self
    }

    /// Returns the ceiling applied to the magnitude of one `power@1` reading.
    pub fn max_abs_watts(&self) -> f64 {
        self.max_abs_watts
    }

    /// Returns the ceiling applied to the energy one reading may contribute.
    pub fn max_delta_kwh(&self) -> f64 {
        self.max_delta_kwh
    }

    /// Returns the tariff used to price grid energy.
    pub fn tariff(&self) -> &TariffSchedule {
        &self.tariff
    }

    /// Maximum interval, in seconds, across which a power sample is integrated.
    pub fn max_gap_secs(&self) -> i64 {
        self.max_gap_secs
    }

    /// Number of sources currently tracked (never above [`MAX_TRACKED_SOURCES`]).
    pub fn tracked_source_count(&self) -> usize {
        self.ledger.sources.len()
    }

    /// Folds an incoming Event's provenance into the tracker's monotonic taint flags.
    pub fn note_provenance(&mut self, provenance: &Provenance) {
        self.ledger.tainted_by_external |= provenance.tainted_by_external;
        self.ledger.llm_derived |= provenance.llm_derived;
    }

    /// Returns `true` once any consumed reading was tainted by external input.
    pub fn tainted_by_external(&self) -> bool {
        self.ledger.tainted_by_external
    }

    /// Returns `true` once any consumed reading was produced by a language model.
    pub fn llm_derived(&self) -> bool {
        self.ledger.llm_derived
    }

    /// Admits one `power@1` sample and integrates it against the source's previous sample.
    ///
    /// The first accepted sample for a source only establishes the baseline. A sample
    /// whose timestamp is not strictly after the previous one is ignored, and a sample
    /// further away than `max_gap_secs` becomes a new baseline instead of being
    /// integrated across the stale window (for example a meter that was offline).
    ///
    /// Once the same Path has delivered an `energy@1` reading the source is in
    /// [`SourceIntegrationMode::EnergyCounter`] and this call only refreshes
    /// `last_watts` and `samples`: the counter already covers that energy, so adding a
    /// trapezoidal contribution here would double-count it.
    pub fn ingest_power(
        &mut self,
        source: &str,
        role: EnergyRole,
        ts: DateTime<Utc>,
        watts: f64,
    ) -> Result<(), EnergyError> {
        check_timestamp(ts)?;
        if !watts.is_finite() {
            return Err(EnergyError::NonFinitePower {
                source: source.to_string(),
            });
        }
        if watts.abs() > self.max_abs_watts {
            return Err(EnergyError::OutOfRange {
                field: "watts",
                value: watts,
                limit: self.max_abs_watts,
            });
        }
        if !role.is_signed() && watts < 0.0 {
            return Err(EnergyError::NegativePower {
                source: source.to_string(),
                role,
                watts,
            });
        }
        self.ensure_source(source, role)?;

        let today = self.advance_day(ts);
        let previous = self
            .ledger
            .sources
            .get(source)
            .and_then(|tracked| tracked.state.power());
        let Some(PowerSample {
            watts: previous_watts,
            ts: previous_ts,
            ..
        }) = previous
        else {
            self.record_power_sample(source, ts, watts);
            return Ok(());
        };

        if ts <= previous_ts {
            // Out-of-order sample: ignore it rather than rewinding the accumulator.
            return Ok(());
        }
        let gap_micros = duration_micros(ts.signed_duration_since(previous_ts));
        if self.source_mode(source) == SourceIntegrationMode::EnergyCounter
            || gap_micros > self.max_gap_secs.saturating_mul(1_000_000)
        {
            self.record_power_sample(source, ts, watts);
            return Ok(());
        }

        let segments = power_segments(role, previous_ts, previous_watts, ts, watts);
        for (segment_start, segment_start_watts, segment_end, segment_end_watts) in segments {
            let splits = self.priced_segments(segment_start.max(today), segment_end);
            for (piece_start, piece_end, tier) in splits {
                let dt_secs = duration_micros(piece_end.signed_duration_since(piece_start)) as f64
                    / 1_000_000.0;
                if dt_secs <= 0.0 {
                    continue;
                }
                let start_watts = interpolate(
                    segment_start_watts,
                    segment_end_watts,
                    segment_start,
                    segment_end,
                    piece_start,
                );
                let end_watts = interpolate(
                    segment_start_watts,
                    segment_end_watts,
                    segment_start,
                    segment_end,
                    piece_end,
                );
                let kwh = 0.5 * (start_watts + end_watts) * (dt_secs / 3_600.0) / 1_000.0;
                if kwh == 0.0 {
                    continue;
                }
                let effective = effective_role(role, kwh > 0.0);
                self.accumulate(source, effective, &tier, kwh.abs())?;
                if let Some(TrackedSource {
                    state: SourceState::Power(power),
                    ..
                }) = self.ledger.sources.get_mut(source)
                {
                    power.integrated_until = Some(piece_end);
                }
            }
        }

        self.record_power_sample(source, ts, watts);
        Ok(())
    }

    /// Admits one `energy@1` sample and prices the resulting delta with the active tier.
    ///
    /// With `cumulative == true` the first sample establishes the counter baseline.
    /// Later samples contribute `new - previous`, and the counter is read as:
    ///
    /// * `kwh >= previous`: a normal increment of `kwh - previous`.
    /// * `kwh <= previous * 0.5`: a genuine counter reset, contributing `kwh`.
    /// * otherwise: rounding jitter (`12000.40 -> 12000.39`), contributing nothing and
    ///   keeping the previous high-water mark so later increments stay exact.
    ///
    /// With `cumulative == false` each sample contributes its own delta.
    ///
    /// A reading whose timestamp is not strictly after the last accepted `energy@1`
    /// timestamp is ignored without touching the totals, and the first accepted reading
    /// switches the source to [`SourceIntegrationMode::EnergyCounter`] for good.
    pub fn ingest_energy(
        &mut self,
        source: &str,
        role: EnergyRole,
        ts: DateTime<Utc>,
        kwh: f64,
        cumulative: bool,
    ) -> Result<(), EnergyError> {
        check_timestamp(ts)?;
        if !kwh.is_finite() {
            return Err(EnergyError::NonFiniteEnergy {
                source: source.to_string(),
            });
        }
        if kwh < 0.0 {
            return Err(EnergyError::NegativeEnergy {
                source: source.to_string(),
            });
        }
        if kwh > ABSOLUTE_MAX_KWH {
            return Err(EnergyError::OutOfRange {
                field: "kwh",
                value: kwh,
                limit: ABSOLUTE_MAX_KWH,
            });
        }
        if role.is_signed() {
            return Err(EnergyError::SignedRoleEnergyReading { role });
        }
        let state = self
            .ledger
            .sources
            .get(source)
            .map_or(SourceState::Unseen, |tracked| tracked.state);
        let previous_ts = state.energy_ts();
        if previous_ts.is_some_and(|prev| ts <= prev) {
            return self.ensure_source(source, role);
        }

        let previous = state.cumulative();
        let (delta, next_counter) = if !cumulative {
            (kwh, EnergyReading::Delta)
        } else {
            match previous {
                None => (0.0, EnergyReading::Cumulative(kwh)),
                Some(previous) if kwh >= previous => {
                    (kwh - previous, EnergyReading::Cumulative(kwh))
                }
                // Genuine reset: the counter restarted near zero, so the whole reading
                // is new energy.
                Some(previous) if kwh <= previous * 0.5 => (kwh, EnergyReading::Cumulative(kwh)),
                // Minor wobble below the high-water mark: count nothing and keep the
                // high-water mark so the next real increment is measured from it.
                Some(previous) => (0.0, EnergyReading::Cumulative(previous)),
            }
        };

        if !delta.is_finite() || delta > self.max_delta_kwh {
            return Err(EnergyError::OutOfRange {
                field: "delta_kwh",
                value: delta,
                limit: self.max_delta_kwh,
            });
        }

        self.ensure_source(source, role)?;
        let today = self.advance_day(ts);
        if delta > 0.0 && ts >= today {
            if let Some(start) = previous_ts {
                let span = (ts - start).as_seconds_f64();
                let covered = state
                    .power()
                    .and_then(|p| p.integrated_until)
                    .unwrap_or(start);
                for (a, b, tier) in self.priced_segments(start.max(today).max(covered), ts) {
                    self.accumulate(
                        source,
                        role,
                        &tier,
                        delta * ((b - a).as_seconds_f64() / span),
                    )?;
                }
            } else {
                self.accumulate(source, role, &self.rate_at(ts), delta)?;
            }
        }

        if let Some(tracked) = self.ledger.sources.get_mut(source) {
            tracked.state = SourceState::Counter {
                last_energy_ts: ts,
                reading: next_counter,
                last_power: state.power(),
            };
            if self.ledger.window_start.is_none_or(|start| ts >= start) {
                tracked.samples = tracked.samples.saturating_add(1);
            }
        }
        self.touch(ts);
        Ok(())
    }

    /// Builds the immutable `energy.summary@1` payload for the current state.
    ///
    /// Every numeric field is scrubbed to a finite value, so a summary can never carry
    /// `NaN` or an infinity even if a caller mutated a public field.
    pub fn summary(&self, include_sources: bool) -> EnergySummary {
        let reference = self.ledger.updated_at.unwrap_or_else(Utc::now);
        let window_start = self.ledger.window_start.unwrap_or(reference);
        let active_tier = self.rate_at(reference);
        let import_rate = finite_or_zero(active_tier.import_rate_per_kwh);
        let export_rate = finite_or_zero(active_tier.export_rate_per_kwh);
        // Idle rollover advances updated_at to midnight without a meter reading.
        let has_reading = self
            .ledger
            .sources
            .values()
            .any(|source| source.samples > 0);
        let grid_import_kwh = finite_or_zero(self.ledger.grid_import_kwh);
        let grid_export_kwh = finite_or_zero(self.ledger.grid_export_kwh);
        let solar_kwh = finite_or_zero(self.ledger.solar_kwh);
        let self_consumed_solar_kwh = finite_or_zero((solar_kwh - grid_export_kwh).max(0.0));
        let self_consumption_ratio = if solar_kwh <= 0.0 {
            0.0
        } else {
            finite_or_zero((self_consumed_solar_kwh / solar_kwh).clamp(0.0, 1.0))
        };
        let import_cost = finite_or_zero(self.ledger.import_cost);
        let export_credit = finite_or_zero(self.ledger.export_credit);
        let sources = if include_sources {
            self.ledger
                .sources
                .iter()
                .map(|(id, tracked)| (id.clone(), tracked.totals()))
                .collect()
        } else {
            BTreeMap::new()
        };
        let tier_breakdown = self
            .ledger
            .tier_breakdown
            .iter()
            .map(|(name, totals)| {
                (
                    name.clone(),
                    TierTotals {
                        import_kwh: finite_or_zero(totals.import_kwh),
                        export_kwh: finite_or_zero(totals.export_kwh),
                        import_cost: finite_or_zero(totals.import_cost),
                        export_credit: finite_or_zero(totals.export_credit),
                    },
                )
            })
            .collect();

        EnergySummary {
            window_start,
            updated_at: reference,
            grid_import_kwh,
            grid_export_kwh,
            solar_kwh,
            battery_charge_kwh: finite_or_zero(self.ledger.battery_charge_kwh),
            battery_discharge_kwh: finite_or_zero(self.ledger.battery_discharge_kwh),
            ev_charge_kwh: finite_or_zero(self.ledger.ev_charge_kwh),
            net_grid_kwh: finite_or_zero(grid_import_kwh - grid_export_kwh),
            self_consumed_solar_kwh,
            self_consumption_ratio,
            import_cost,
            export_credit,
            net_cost: finite_or_zero(import_cost - export_credit),
            currency: self.tariff.currency.clone(),
            active_tariff_tier: active_tier.name.clone(),
            active_import_rate_per_kwh: import_rate,
            active_export_rate_per_kwh: export_rate,
            current_import_price_per_kwh: has_reading.then_some(import_rate),
            current_export_price_per_kwh: has_reading.then_some(export_rate),
            tier_breakdown,
            sources,
            daily: self
                .ledger
                .daily
                .winner_for(self.local_date(reference), &self.daily_precedence),
        }
    }

    fn local_date(&self, ts: DateTime<Utc>) -> chrono::NaiveDate {
        if let Some(zone) = self.zone {
            zone.local_date(ts)
        } else {
            self.tariff.local_datetime(ts).date()
        }
    }

    /// Admits a provider-reported daily rollup without adding to live integrated totals.
    pub fn ingest_daily(
        &mut self,
        trusted_source: &str,
        row: crate::schemas::EnergyDaily,
        now: DateTime<Utc>,
    ) -> Result<bool, EnergyError> {
        let today = self.local_date(now);
        let expected_zone = self.zone.and_then(|z| z.name());
        let changed = self
            .ledger
            .daily
            .ingest(row, trusted_source, today, now, expected_zone)?;
        if changed {
            self.ledger.updated_at = Some(now);
        }
        Ok(changed)
    }

    /// Returns the accumulation mode currently in force for `source`.
    pub fn source_mode(&self, source: &str) -> SourceIntegrationMode {
        self.ledger
            .sources
            .get(source)
            .map_or(SourceIntegrationMode::PowerIntegrated, |tracked| {
                tracked.state.mode()
            })
    }

    fn ensure_source(&mut self, source: &str, role: EnergyRole) -> Result<(), EnergyError> {
        if let Some(existing) = self.ledger.sources.get(source) {
            if existing.role != role {
                return Err(EnergyError::RoleConflict {
                    source: source.to_string(),
                    existing: existing.role,
                    incoming: role,
                });
            }
            return Ok(());
        }
        if self.ledger.sources.len() >= MAX_TRACKED_SOURCES {
            return Err(EnergyError::TooManySources {
                limit: MAX_TRACKED_SOURCES,
            });
        }
        self.ledger
            .sources
            .insert(source.to_string(), TrackedSource::new(role));
        Ok(())
    }

    fn record_power_sample(&mut self, source: &str, ts: DateTime<Utc>, watts: f64) {
        if let Some(tracked) = self.ledger.sources.get_mut(source) {
            let sample = PowerSample {
                watts,
                ts,
                integrated_until: tracked.state.power().and_then(|p| p.integrated_until),
            };
            match &mut tracked.state {
                SourceState::Counter { last_power, .. } => *last_power = Some(sample),
                _ => tracked.state = SourceState::Power(sample),
            }
            if self.ledger.window_start.is_none_or(|start| ts >= start) {
                tracked.samples = tracked.samples.saturating_add(1);
            }
        }
        self.touch(ts);
    }

    /// Advance the daily window without inventing a meter sample.
    pub(crate) fn idle(&mut self, now: DateTime<Utc>) -> bool {
        let midnight = self.midnight(now);
        if self.ledger.updated_at.is_some_and(|ts| ts >= midnight) {
            return false;
        }
        self.advance_day(midnight);
        self.touch(midnight);
        true
    }

    fn touch(&mut self, ts: DateTime<Utc>) {
        self.ledger.updated_at = Some(self.ledger.updated_at.map_or(ts, |t| t.max(ts)));
    }

    fn midnight(&self, ts: DateTime<Utc>) -> DateTime<Utc> {
        if let Some(zone) = self.zone {
            return zone
                .exact_time_on(zone.local_date(ts), 0, 0)
                .expect("bounded date")
                .at;
        }
        self.tariff
            .to_utc(self.tariff.local_datetime(ts).date().into())
    }

    pub(crate) fn checkpoint(&self, config: &EnergyConfig) -> impl Serialize + '_ {
        Checkpoint {
            version: 1,
            currency: self.tariff.currency.clone(),
            zone: self.zone.and_then(|z| z.name()).map(str::to_owned),
            offset: self
                .zone
                .is_none()
                .then_some(self.tariff.utc_offset_minutes),
            price_source: config.price_source.clone(),
            ledger: &self.ledger,
        }
    }

    pub(crate) fn restore(
        &mut self,
        config: &EnergyConfig,
        bytes: &[u8],
        now: Option<DateTime<Utc>>,
    ) -> Option<()> {
        let saved: Checkpoint<Ledger> = serde_json::from_slice(bytes).ok()?;
        let mut state = saved.ledger;
        let start = state.window_start?;
        let end = state.updated_at?;
        let valid_kwh = |v: f64| (0.0..=ABSOLUTE_MAX_KWH).contains(&v);
        let valid_money = |v: f64| v.abs() <= ABSOLUTE_MAX_KWH;
        if saved.version != 1
            || saved.currency != self.tariff.currency
            || saved.zone.as_deref() != self.zone.and_then(|z| z.name())
            || saved.offset
                != self
                    .zone
                    .is_none()
                    .then_some(self.tariff.utc_offset_minutes)
            || check_timestamp(start).is_err()
            || check_timestamp(end).is_err()
            || start > end
            || start < self.midnight(end)
            || now
                .zip(config.max_future_skew_secs)
                .is_some_and(|(now, skew)| end > now + Duration::seconds(skew))
            || state.sources.len() > MAX_TRACKED_SOURCES
            || state.prices.len() > MAX_PRICES
            || state.tier_breakdown.len() > self.tariff.rules.len() + 2
            || ![
                state.grid_import_kwh,
                state.grid_export_kwh,
                state.solar_kwh,
                state.battery_charge_kwh,
                state.battery_discharge_kwh,
                state.ev_charge_kwh,
            ]
            .into_iter()
            .all(valid_kwh)
            || !valid_money(state.import_cost)
            || !valid_money(state.export_credit)
            || state.tier_breakdown.values().any(|t| {
                !valid_kwh(t.import_kwh)
                    || !valid_kwh(t.export_kwh)
                    || !valid_money(t.import_cost)
                    || !valid_money(t.export_credit)
            })
        {
            return None;
        }
        for (key, s) in &state.sources {
            let path = Path::new(key).ok()?;
            let power = s.state.power();
            if matches!(s.state, SourceState::Unseen)
                || !config.subscribe_glob.matches(&path)
                || config.resolve_role(&path, Some(s.role)) != Some(s.role)
                || !valid_kwh(s.kwh_in)
                || !valid_kwh(s.kwh_out)
                || power.is_some_and(|p| {
                    p.watts.abs() > self.max_abs_watts || (p.watts < 0.0 && !s.role.is_signed())
                })
                || s.state.cumulative().is_some_and(|k| !valid_kwh(k))
                || (s.role.is_signed() && s.state.energy_ts().is_some())
                || [
                    power.map(|p| p.ts),
                    s.state.energy_ts(),
                    power.and_then(|p| p.integrated_until),
                ]
                .into_iter()
                .flatten()
                .any(|t| check_timestamp(t).is_err() || t > end)
                || s.samples == u64::MAX
            {
                return None;
            }
        }
        let prices = std::mem::take(&mut state.prices);
        self.ledger = state;
        if saved.price_source.is_some() && saved.price_source == config.price_source {
            for price in prices.into_values() {
                self.accept_price(price);
            }
        }
        Some(())
    }

    /// Roll only forward. A second meter may still be sending yesterday's samples.
    fn advance_day(&mut self, ts: DateTime<Utc>) -> DateTime<Utc> {
        let today = self.midnight(self.ledger.updated_at.map_or(ts, |t| t.max(ts)));
        if self.ledger.window_start.is_some_and(|start| start < today) {
            let old = std::mem::take(&mut self.ledger);
            self.ledger.sources = old.sources;
            self.ledger.prices = old.prices;
            self.ledger.tainted_by_external = old.tainted_by_external;
            self.ledger.llm_derived = old.llm_derived;
            for source in self.ledger.sources.values_mut() {
                source.kwh_in = 0.0;
                source.kwh_out = 0.0;
                source.samples = 0;
            }
            self.ledger.updated_at = Some(today);
            self.ledger.window_start = Some(today);
            self.ledger.prices.retain(|_, price| price.end > today);
        }
        if ts >= today {
            self.ledger.window_start = Some(self.ledger.window_start.map_or(ts, |t| t.min(ts)));
        }
        today
    }

    pub(crate) fn accept_price(&mut self, p: EnergyPrice) -> bool {
        if p.start >= p.end
            || check_timestamp(p.start).is_err()
            || check_timestamp(p.end).is_err()
            || p.currency != self.tariff.currency
            || p.currency.len() != 3
            || !p.currency.bytes().all(|b| b.is_ascii_uppercase())
            || ![p.import_price_per_kwh, p.export_price_per_kwh]
                .iter()
                .all(|r| r.abs() <= 1e6)
            || self
                .ledger
                .prices
                .values()
                .any(|old| old.start != p.start && old.start < p.end && p.start < old.end)
        {
            return false;
        }
        self.ledger.prices.insert(p.start, p);
        if self.ledger.prices.len() > MAX_PRICES {
            self.ledger.prices.pop_first();
        }
        true
    }

    fn dated_rate(&self, ts: DateTime<Utc>) -> Option<TariffTier> {
        let (_, p) = self.ledger.prices.range(..=ts).next_back()?;
        (ts < p.end).then(|| TariffTier {
            name: "dynamic".into(),
            import_rate_per_kwh: p.import_price_per_kwh,
            export_rate_per_kwh: p.export_price_per_kwh,
        })
    }

    fn rate_at(&self, ts: DateTime<Utc>) -> TariffTier {
        if let Some(rate) = self.dated_rate(ts) {
            return rate;
        }
        let local = self
            .zone
            .map_or_else(|| self.tariff.local_datetime(ts), |z| z.local(ts));
        self.tariff.tier_at_local(local).clone()
    }

    // Only the current day contributes. Split it at clock changes and price edges,
    // then reuse the tariff splitter for local rules and uncovered intervals.
    fn priced_segments(&self, start: DateTime<Utc>, end: DateTime<Utc>) -> Vec<TariffSegment> {
        if end <= start {
            return Vec::new();
        }
        let mut edges = vec![start, end];
        if let Some(zone) = self.zone {
            edges.extend(
                offset_changes(&zone, start, end)
                    .into_iter()
                    .map(|(ts, _)| ts),
            );
        }
        let first = self
            .ledger
            .prices
            .range(..=start)
            .next_back()
            .map_or(start, |(&k, _)| k);
        for (_, p) in self.ledger.prices.range(first..end) {
            edges.extend(
                [p.start, p.end]
                    .into_iter()
                    .filter(|&t| t > start && t < end),
            );
        }
        edges.sort_unstable();
        edges.dedup();
        // Use a fixed offset only up to the next clock change. Avoid expanding
        // historical outages into days of segments that no longer contribute.
        let mut tariff = self.tariff.clone();
        let mut pieces = Vec::new();
        for pair in edges.windows(2) {
            let (mut cursor, until) = (pair[0], pair[1]);
            if let Some(price) = self.dated_rate(cursor) {
                pieces.push((cursor, until, price));
                continue;
            }
            if let Some(zone) = self.zone {
                tariff.utc_offset_minutes = zone.offset_minutes_at(cursor);
            }
            while cursor < until {
                let mut batch = tariff.split_interval(cursor, until);
                // At the cap the final piece absorbs all remaining time. Re-split that tail.
                if batch.len() == MAX_TARIFF_SPLITS {
                    batch.pop();
                }
                cursor = batch.last().expect("positive interval").1;
                pieces.extend(batch);
            }
        }
        pieces
    }

    /// Adds `kwh` (and its price) to the totals for `role` at `tier`.
    ///
    /// Every candidate value is computed and validated as finite *before* anything is
    /// committed, so a runaway reading can never turn the accumulated totals into
    /// `NaN` or infinity, and a rejected step leaves the totals untouched.
    fn accumulate(
        &mut self,
        source: &str,
        role: EnergyRole,
        tier: &TariffTier,
        kwh: f64,
    ) -> Result<(), EnergyError> {
        let kwh = ensure_finite(kwh, "kwh", self.max_delta_kwh)?;

        // Signed roles are decomposed into import/export or charge/discharge by
        // `effective_role` before they reach this point.
        let day = &mut self.ledger;
        let (group, counts_in) = match role {
            EnergyRole::GridImport => (&mut day.grid_import_kwh, true),
            EnergyRole::GridExport => (&mut day.grid_export_kwh, false),
            EnergyRole::Solar => (&mut day.solar_kwh, true),
            EnergyRole::BatteryCharge => (&mut day.battery_charge_kwh, true),
            EnergyRole::BatteryDischarge => (&mut day.battery_discharge_kwh, false),
            EnergyRole::EvCharger => (&mut day.ev_charge_kwh, true),
            EnergyRole::GridNet | EnergyRole::BatteryNet => return Ok(()),
        };
        let group_total = ensure_finite(*group + kwh, "group_kwh", ABSOLUTE_MAX_KWH)?;
        let tracked = day.sources.get_mut(source).expect("admitted source");
        let meter = if counts_in {
            &mut tracked.kwh_in
        } else {
            &mut tracked.kwh_out
        };
        let meter_total = ensure_finite(*meter + kwh, "source_kwh", ABSOLUTE_MAX_KWH)?;

        // Stage each priced segment before committing either the tier or daily totals.
        if matches!(role, EnergyRole::GridImport | EnergyRole::GridExport) {
            let mut totals = day
                .tier_breakdown
                .get(&tier.name)
                .cloned()
                .unwrap_or_default();
            if counts_in {
                let cost = ensure_finite(
                    kwh * tier.import_rate_per_kwh,
                    "import_cost",
                    self.max_delta_kwh,
                )?;
                totals.add_import(kwh, cost);
                ensure_finite(totals.import_kwh, "tier_import_kwh", ABSOLUTE_MAX_KWH)?;
                ensure_finite(totals.import_cost, "tier_import_cost", ABSOLUTE_MAX_KWH)?;
                day.import_cost =
                    ensure_finite(day.import_cost + cost, "import_cost", ABSOLUTE_MAX_KWH)?;
            } else {
                let credit = ensure_finite(
                    kwh * tier.export_rate_per_kwh,
                    "export_credit",
                    self.max_delta_kwh,
                )?;
                totals.add_export(kwh, credit);
                ensure_finite(totals.export_kwh, "tier_export_kwh", ABSOLUTE_MAX_KWH)?;
                ensure_finite(totals.export_credit, "tier_export_credit", ABSOLUTE_MAX_KWH)?;
                day.export_credit = ensure_finite(
                    day.export_credit + credit,
                    "export_credit",
                    ABSOLUTE_MAX_KWH,
                )?;
            }
            day.tier_breakdown.insert(tier.name.clone(), totals);
        }
        *group = group_total;
        *meter = meter_total;
        Ok(())
    }
}

/// Rejects a timestamp outside the supported year window before any state is touched.
fn check_timestamp(ts: DateTime<Utc>) -> Result<(), EnergyError> {
    let year = ts.year();
    if (MIN_TIMESTAMP_YEAR..=MAX_TIMESTAMP_YEAR).contains(&year) {
        Ok(())
    } else {
        Err(EnergyError::TimestampOutOfRange { year })
    }
}

/// Returns `value` when it is finite and `fallback` otherwise.
fn sanitize_limit(value: f64, fallback: f64) -> f64 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        fallback
    }
}

/// Returns `value` when it is finite and `0.0` otherwise.
fn finite_or_zero(value: f64) -> f64 {
    if value.is_finite() {
        value
    } else {
        0.0
    }
}

/// Returns `value` when it is finite, or a rejection naming the offending field.
fn ensure_finite(value: f64, field: &'static str, limit: f64) -> Result<f64, EnergyError> {
    if value.is_finite() {
        Ok(value)
    } else {
        Err(EnergyError::OutOfRange {
            field,
            value,
            limit,
        })
    }
}

/// Whole microseconds between two instants, falling back to milliseconds on overflow.
fn duration_micros(duration: Duration) -> i64 {
    duration
        .num_microseconds()
        .unwrap_or_else(|| duration.num_milliseconds().saturating_mul(1_000))
}

/// Returns `true` when `start` and `end` have strictly opposite signs.
///
/// Written as two comparisons rather than `start * end < 0.0` so that an extreme pair
/// of values cannot underflow to `-0.0` and hide a real zero crossing.
fn sign_changed(start: f64, end: f64) -> bool {
    (start > 0.0 && end < 0.0) || (start < 0.0 && end > 0.0)
}

/// Maps a signed role's sub-segment to the concrete role it contributes to.
fn effective_role(role: EnergyRole, positive: bool) -> EnergyRole {
    match role {
        EnergyRole::GridNet if positive => EnergyRole::GridImport,
        EnergyRole::GridNet => EnergyRole::GridExport,
        EnergyRole::BatteryNet if positive => EnergyRole::BatteryCharge,
        EnergyRole::BatteryNet => EnergyRole::BatteryDischarge,
        other => other,
    }
}

/// Splits one sample pair at its zero crossing when a signed role changes sign.
fn power_segments(
    role: EnergyRole,
    start: DateTime<Utc>,
    start_watts: f64,
    end: DateTime<Utc>,
    end_watts: f64,
) -> Vec<(DateTime<Utc>, f64, DateTime<Utc>, f64)> {
    let total_micros = duration_micros(end.signed_duration_since(start));
    // `sign_changed` avoids `start_watts * end_watts < 0.0`, whose product can
    // underflow to `-0.0` for extreme magnitudes and hide a real crossing.
    if role.is_signed() && sign_changed(start_watts, end_watts) && total_micros > 1 {
        let fraction = start_watts / (start_watts - end_watts);
        let zero_micros =
            ((fraction * total_micros as f64).round() as i64).clamp(1, total_micros - 1);
        let zero_at = start + Duration::microseconds(zero_micros);
        vec![
            (start, start_watts, zero_at, 0.0),
            (zero_at, 0.0, end, end_watts),
        ]
    } else {
        vec![(start, start_watts, end, end_watts)]
    }
}

/// Linear interpolation of power at `ts` inside `[start, end]`.
fn interpolate(
    start_watts: f64,
    end_watts: f64,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    ts: DateTime<Utc>,
) -> f64 {
    let total_micros = duration_micros(end.signed_duration_since(start)) as f64;
    if total_micros <= 0.0 {
        return end_watts;
    }
    let offset_micros = duration_micros(ts.signed_duration_since(start)) as f64;
    let fraction = (offset_micros / total_micros).clamp(0.0, 1.0);
    start_watts + (end_watts - start_watts) * fraction
}

/// Validates a configured stale-gap budget.
pub(crate) fn validate_max_gap_secs(max_gap_secs: i64) -> SdkResult<()> {
    if max_gap_secs <= 0 {
        return Err(wrath_adapter_sdk::SdkError::handler(
            "invalid_energy_config",
            "max_gap_secs must be a positive number of seconds",
        ));
    }
    Ok(())
}

/// Validates the configured magnitude bounds.
pub(crate) fn validate_limits(max_abs_watts: f64, max_delta_kwh: f64) -> SdkResult<()> {
    if !max_abs_watts.is_finite() || max_abs_watts <= 0.0 {
        return Err(wrath_adapter_sdk::SdkError::handler(
            "invalid_energy_config",
            "max_abs_watts must be a finite, positive number of watts",
        ));
    }
    if !max_delta_kwh.is_finite() || max_delta_kwh <= 0.0 {
        return Err(wrath_adapter_sdk::SdkError::handler(
            "invalid_energy_config",
            "max_delta_kwh must be a finite, positive number of kilowatt-hours",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tariff::{DayFilter, TariffRule};
    use chrono::TimeZone;

    fn at(hour: u32, minute: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 15, hour, minute, 0).unwrap()
    }

    fn flat_tariff() -> TariffSchedule {
        TariffSchedule::flat("USD", 0.10, 0.10).unwrap()
    }

    #[test]
    fn legacy_counter_preserves_overlap_and_requires_complete_samples() {
        let mut wire = serde_json::json!({
            "mode":"EnergyCounter","last_watts":120.0,"last_ts":at(9,0),
            "integrated_until":at(8,45),"last_energy_ts":at(8,30),"last_cumulative_kwh":10.0
        });
        let state: SourceState = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(state).unwrap(), wire);
        wire["last_ts"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<SourceState>(wire.clone()).is_err());
        wire["last_watts"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<SourceState>(wire.clone()).is_err());
        wire["integrated_until"] = serde_json::Value::Null;
        wire["last_energy_ts"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<SourceState>(wire).is_err());
    }

    #[test]
    fn midnight_keeps_each_baseline_and_never_reopens_yesterday() {
        let mut t = EnergyTracker::new(flat_tariff(), 3600);
        let role = EnergyRole::GridImport;
        let before = at(23, 30);
        let after = before + Duration::hours(1);
        t.ingest_energy("/grid", role, before, 40.0, true).unwrap();
        t.ingest_power("/pv", EnergyRole::Solar, before, 0.0)
            .unwrap();
        t.ingest_energy("/grid", role, after, 42.0, true).unwrap();
        t.ingest_power("/pv", EnergyRole::Solar, after, 2000.0)
            .unwrap();
        t.ingest_energy("/late", role, before, 99.0, false).unwrap();
        let s = t.summary(true);
        assert_eq!(s.window_start, before + Duration::minutes(30));
        assert_eq!(s.grid_import_kwh, 1.0);
        assert_eq!(s.solar_kwh, 0.75);
        assert_eq!(s.sources["/grid"].samples, 1);
        assert_eq!(s.tier_breakdown["flat"].import_cost, 0.1);
    }

    #[test]
    fn idle_rollover_follows_both_clock_changes_and_keeps_counter_mode() {
        let mut t = EnergyTracker::new(flat_tariff(), 3600);
        t.zone = Some(HomeZone::named("Europe/Amsterdam").unwrap());
        for (month, day, hour) in [(3, 29, 22), (10, 25, 23)] {
            let midnight = Utc.with_ymd_and_hms(2026, month, day, hour, 0, 0).unwrap();
            let before = midnight - Duration::minutes(30);
            let role = EnergyRole::GridImport;
            let base = month as f64 * 10.0;
            t.ingest_energy("/grid", role, before, base, true).unwrap();
            t.ingest_energy("/aux", role, before, 5.0, false).unwrap();
            assert!(!t.idle(midnight - Duration::seconds(1)));
            let mut config = EnergyConfig::new(flat_tariff())
                .with_binding("/**", role)
                .unwrap();
            config.zone = t.zone;
            let bytes = serde_json::to_vec(&t.checkpoint(&config)).unwrap();
            t = EnergyTracker::new(flat_tariff(), 3600);
            t.zone = config.zone;
            t.restore(&config, &bytes, Some(midnight)).unwrap();
            assert!(t.idle(midnight));
            assert_eq!(t.summary(false).grid_import_kwh, 0.0);
            let after = midnight + Duration::minutes(30);
            t.ingest_power("/grid", role, after, 2000.0).unwrap();
            t.ingest_energy("/grid", role, after, base + 2.0, true)
                .unwrap();
            assert_eq!(t.summary(false).grid_import_kwh, 1.0);
        }
    }

    #[test]
    fn constant_and_ramped_power_integrate_analytically() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(10, 0),
                2_000.0,
            )
            .unwrap();
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(10, 30),
                2_000.0,
            )
            .unwrap();
        let summary = tracker.summary(false);
        assert!((summary.grid_import_kwh - 1.0).abs() < 1e-9);
        assert!((summary.import_cost - 0.10).abs() < 1e-9);

        tracker
            .ingest_power("/meters/solar", EnergyRole::Solar, at(11, 0), 1_000.0)
            .unwrap();
        tracker
            .ingest_power("/meters/solar", EnergyRole::Solar, at(12, 0), 3_000.0)
            .unwrap();
        assert!((tracker.summary(false).solar_kwh - 2.0).abs() < 1e-9);
    }

    #[test]
    fn signed_role_zero_crossing_splits_import_and_export() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_power("/meters/grid/net", EnergyRole::GridNet, at(13, 0), 2_000.0)
            .unwrap();
        tracker
            .ingest_power("/meters/grid/net", EnergyRole::GridNet, at(14, 0), -2_000.0)
            .unwrap();
        let summary = tracker.summary(true);
        assert!((summary.grid_import_kwh - 0.5).abs() < 1e-9);
        assert!((summary.grid_export_kwh - 0.5).abs() < 1e-9);
        assert!((summary.import_cost - 0.05).abs() < 1e-9);
        assert!((summary.export_credit - 0.05).abs() < 1e-9);
        assert!((summary.net_cost - 0.0).abs() < 1e-9);
        let totals = summary.sources.get("/meters/grid/net").unwrap();
        assert!((totals.kwh_in - 0.5).abs() < 1e-9);
        assert!((totals.kwh_out - 0.5).abs() < 1e-9);
    }

    #[test]
    fn tariff_boundaries_price_each_sub_segment_exactly() {
        let tariff = TariffSchedule::new(
            "USD",
            0,
            TariffTier::new("off_peak", 0.10, 0.05).unwrap(),
            vec![TariffRule::new(
                TariffTier::new("peak", 0.40, 0.05).unwrap(),
                DayFilter::All,
                960,
                1200,
            )
            .unwrap()],
        )
        .unwrap();
        let mut tracker = EnergyTracker::new(tariff, 7_200);
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(15, 30),
                1_000.0,
            )
            .unwrap();
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(16, 30),
                3_000.0,
            )
            .unwrap();
        let summary = tracker.summary(false);
        assert!((summary.grid_import_kwh - 2.0).abs() < 1e-9);
        assert!((summary.import_cost - 0.575).abs() < 1e-9);
        let off_peak = summary.tier_breakdown.get("off_peak").unwrap();
        assert!((off_peak.import_kwh - 0.75).abs() < 1e-9);
        assert!((off_peak.import_cost - 0.075).abs() < 1e-9);
        let peak = summary.tier_breakdown.get("peak").unwrap();
        assert!((peak.import_kwh - 1.25).abs() < 1e-9);
        assert!((peak.import_cost - 0.50).abs() < 1e-9);
    }

    #[test]
    fn monotonic_and_stale_gap_rules_hold() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_power("/meters/solar", EnergyRole::Solar, at(10, 0), 1_000.0)
            .unwrap();
        tracker
            .ingest_power("/meters/solar", EnergyRole::Solar, at(9, 0), 1_000.0)
            .unwrap();
        assert!((tracker.summary(false).solar_kwh - 0.0).abs() < 1e-9);
        tracker
            .ingest_power("/meters/solar", EnergyRole::Solar, at(10, 30), 1_000.0)
            .unwrap();
        assert!((tracker.summary(false).solar_kwh - 0.5).abs() < 1e-9);
        tracker
            .ingest_power("/meters/solar", EnergyRole::Solar, at(15, 0), 1_000.0)
            .unwrap();
        assert!((tracker.summary(false).solar_kwh - 0.5).abs() < 1e-9);
        tracker
            .ingest_power("/meters/solar", EnergyRole::Solar, at(15, 30), 1_000.0)
            .unwrap();
        assert!((tracker.summary(false).solar_kwh - 1.0).abs() < 1e-9);
    }

    #[test]
    fn invalid_readings_are_rejected_without_corrupting_state() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        assert!(matches!(
            tracker.ingest_power("/m", EnergyRole::Solar, at(0, 0), f64::NAN),
            Err(EnergyError::NonFinitePower { .. })
        ));
        assert!(matches!(
            tracker.ingest_power("/m", EnergyRole::Solar, at(0, 0), f64::INFINITY),
            Err(EnergyError::NonFinitePower { .. })
        ));
        assert!(matches!(
            tracker.ingest_power("/m", EnergyRole::Solar, at(0, 0), -1.0),
            Err(EnergyError::NegativePower { .. })
        ));
        assert!(matches!(
            tracker.ingest_power("/m", EnergyRole::GridImport, at(0, 0), -1.0),
            Err(EnergyError::NegativePower { .. })
        ));
        assert!(tracker
            .ingest_power("/g", EnergyRole::GridNet, at(0, 0), -2_000.0)
            .is_ok());
        assert!(matches!(
            tracker.ingest_energy("/m", EnergyRole::Solar, at(0, 0), f64::NAN, false),
            Err(EnergyError::NonFiniteEnergy { .. })
        ));
        assert!(matches!(
            tracker.ingest_energy("/m", EnergyRole::Solar, at(0, 0), -0.5, false),
            Err(EnergyError::NegativeEnergy { .. })
        ));
        assert!(matches!(
            tracker.ingest_energy("/m", EnergyRole::GridNet, at(0, 0), 0.5, false),
            Err(EnergyError::SignedRoleEnergyReading { .. })
        ));
        let summary = tracker.summary(true);
        assert!((summary.solar_kwh - 0.0).abs() < 1e-9);
        assert!((summary.grid_import_kwh - 0.0).abs() < 1e-9);
        assert!((summary.grid_export_kwh - 0.0).abs() < 1e-9);
    }

    #[test]
    fn cumulative_counters_handle_baseline_increments_and_resets() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(0, 0),
                100.0,
                true,
            )
            .unwrap();
        assert!((tracker.summary(false).grid_import_kwh - 0.0).abs() < 1e-9);
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(1, 0),
                101.5,
                true,
            )
            .unwrap();
        assert!((tracker.summary(false).grid_import_kwh - 1.5).abs() < 1e-9);
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(2, 0),
                0.5,
                true,
            )
            .unwrap();
        assert!((tracker.summary(false).grid_import_kwh - 2.0).abs() < 1e-9);
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(3, 0),
                0.5,
                true,
            )
            .unwrap();
        assert!((tracker.summary(false).grid_import_kwh - 2.0).abs() < 1e-9);
    }

    #[test]
    fn delta_energy_readings_add_directly() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(1, 0),
                0.25,
                false,
            )
            .unwrap();
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(2, 0),
                0.75,
                false,
            )
            .unwrap();
        let summary = tracker.summary(true);
        assert!((summary.grid_import_kwh - 1.0).abs() < 1e-9);
        assert!((summary.import_cost - 0.10).abs() < 1e-9);
        assert_eq!(
            summary.sources.get("/meters/grid/import").unwrap().samples,
            2
        );
    }

    #[test]
    fn tracked_sources_are_bounded() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        for index in 0..MAX_TRACKED_SOURCES {
            tracker
                .ingest_power(
                    &format!("/meters/{index}"),
                    EnergyRole::Solar,
                    at(0, 0),
                    100.0,
                )
                .unwrap();
        }
        assert_eq!(tracker.tracked_source_count(), MAX_TRACKED_SOURCES);
        assert!(matches!(
            tracker.ingest_power("/meters/overflow", EnergyRole::Solar, at(0, 0), 100.0),
            Err(EnergyError::TooManySources { .. })
        ));
        assert_eq!(tracker.tracked_source_count(), MAX_TRACKED_SOURCES);
        tracker
            .ingest_power("/meters/0", EnergyRole::Solar, at(1, 0), 100.0)
            .unwrap();
        assert!((tracker.summary(false).solar_kwh - 0.1).abs() < 1e-9);
    }

    #[test]
    fn source_role_changes_are_rejected() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_power("/meters/mixed", EnergyRole::Solar, at(0, 0), 100.0)
            .unwrap();
        assert!(matches!(
            tracker.ingest_power("/meters/mixed", EnergyRole::EvCharger, at(5, 0), 100.0),
            Err(EnergyError::RoleConflict { .. })
        ));
        assert_eq!(
            tracker
                .summary(true)
                .sources
                .get("/meters/mixed")
                .unwrap()
                .role,
            EnergyRole::Solar
        );
    }

    #[test]
    fn summary_derived_fields_follow_the_documented_formulas() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_power("/meters/solar", EnergyRole::Solar, at(10, 0), 2_000.0)
            .unwrap();
        tracker
            .ingest_power("/meters/solar", EnergyRole::Solar, at(11, 0), 2_000.0)
            .unwrap();
        tracker
            .ingest_power(
                "/meters/grid/export",
                EnergyRole::GridExport,
                at(10, 0),
                500.0,
            )
            .unwrap();
        tracker
            .ingest_power(
                "/meters/grid/export",
                EnergyRole::GridExport,
                at(11, 0),
                500.0,
            )
            .unwrap();
        let summary = tracker.summary(false);
        assert!((summary.self_consumed_solar_kwh - 1.5).abs() < 1e-9);
        assert!((summary.self_consumption_ratio - 0.75).abs() < 1e-9);
        assert!((summary.net_grid_kwh + 0.5).abs() < 1e-9);
        assert!((summary.export_credit - 0.05).abs() < 1e-9);
        assert!((summary.net_cost + 0.05).abs() < 1e-9);
        assert!(summary.sources.is_empty());
        assert_eq!(summary.currency, "USD");
        assert_eq!(summary.active_tariff_tier, "flat");
    }

    #[test]
    fn provenance_flags_only_ever_grow() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        assert!(!tracker.tainted_by_external());
        tracker.note_provenance(&Provenance::from_origin(
            wrath_adapter_sdk::wrath_core::Origin::ExternalUntrusted,
        ));
        assert!(tracker.tainted_by_external());
        tracker.note_provenance(&Provenance::from_origin(
            wrath_adapter_sdk::wrath_core::Origin::Adapter,
        ));
        assert!(tracker.tainted_by_external());
        assert!(!tracker.llm_derived());
        tracker.note_provenance(&Provenance::from_origin(
            wrath_adapter_sdk::wrath_core::Origin::LlmDerived,
        ));
        assert!(tracker.llm_derived());
    }

    // -----------------------------------------------------------------------
    // H6: extreme timestamps never panic and never poison state
    // -----------------------------------------------------------------------

    /// Offset variants covering the whole accepted `-720..=840` minute range.
    fn offset_tariffs() -> Vec<TariffSchedule> {
        [-720, -300, 0, 330, 840]
            .into_iter()
            .map(|offset| {
                TariffSchedule::new(
                    "USD",
                    offset,
                    TariffTier::new("off_peak", 0.10, 0.05).unwrap(),
                    vec![TariffRule::new(
                        TariffTier::new("peak", 0.40, 0.05).unwrap(),
                        DayFilter::All,
                        960,
                        1200,
                    )
                    .unwrap()],
                )
                .unwrap()
            })
            .collect()
    }

    #[test]
    fn extreme_timestamps_are_rejected_without_panicking_or_mutating_state() {
        for tariff in offset_tariffs() {
            let mut tracker = EnergyTracker::new(tariff, 3_600);
            for extreme in [DateTime::<Utc>::MAX_UTC, DateTime::<Utc>::MIN_UTC] {
                assert!(matches!(
                    tracker.ingest_power("/m", EnergyRole::Solar, extreme, 1_000.0),
                    Err(EnergyError::TimestampOutOfRange { .. })
                ));
                assert!(matches!(
                    tracker.ingest_energy("/m", EnergyRole::Solar, extreme, 1.0, true),
                    Err(EnergyError::TimestampOutOfRange { .. })
                ));
            }
            assert_eq!(tracker.tracked_source_count(), 0);
            let summary = tracker.summary(true);
            assert_eq!(summary.window_start, summary.updated_at);
            assert!((summary.solar_kwh - 0.0).abs() < 1e-9);
            assert!((summary.grid_import_kwh - 0.0).abs() < 1e-9);
            assert!(summary.sources.is_empty());
        }
    }

    #[test]
    fn timestamps_outside_the_supported_years_are_rejected_before_any_state_change() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_power("/meters/solar", EnergyRole::Solar, at(10, 0), 1_000.0)
            .unwrap();
        let before = tracker.summary(false);
        let long_after = Utc.with_ymd_and_hms(2_200, 1, 1, 0, 0, 0).unwrap();
        assert!(matches!(
            tracker.ingest_power("/meters/solar", EnergyRole::Solar, long_after, 1_000.0),
            Err(EnergyError::TimestampOutOfRange { year: 2_200 })
        ));
        let after = tracker.summary(false);
        assert_eq!(before.updated_at, after.updated_at);
        assert_eq!(before.window_start, after.window_start);
        assert!((after.solar_kwh - 0.0).abs() < 1e-9);
    }

    // -----------------------------------------------------------------------
    // H7: magnitude bounds and finite-output guarantee
    // -----------------------------------------------------------------------

    /// Returns `true` when every numeric field of `summary` is finite.
    fn summary_is_finite(summary: &EnergySummary) -> bool {
        let values = [
            summary.grid_import_kwh,
            summary.grid_export_kwh,
            summary.solar_kwh,
            summary.battery_charge_kwh,
            summary.battery_discharge_kwh,
            summary.ev_charge_kwh,
            summary.net_grid_kwh,
            summary.self_consumed_solar_kwh,
            summary.self_consumption_ratio,
            summary.import_cost,
            summary.export_credit,
            summary.net_cost,
            summary.active_import_rate_per_kwh,
            summary.active_export_rate_per_kwh,
        ];
        values.iter().all(|value| value.is_finite())
            && summary.tier_breakdown.values().all(|tier| {
                tier.import_kwh.is_finite()
                    && tier.export_kwh.is_finite()
                    && tier.import_cost.is_finite()
                    && tier.export_credit.is_finite()
            })
            && summary.sources.values().all(|source| {
                source.last_watts.is_none_or(|watts| watts.is_finite())
                    && source.kwh_in.is_finite()
                    && source.kwh_out.is_finite()
            })
    }

    #[test]
    fn runaway_magnitudes_are_rejected_and_totals_stay_finite() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(10, 0),
                1_000.0,
            )
            .unwrap();
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(10, 30),
                1_000.0,
            )
            .unwrap();
        // A real counter baseline must exist for the per-delta bound to be meaningful.
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(10, 45),
                100.0,
                true,
            )
            .unwrap();
        let before = tracker.summary(true);
        assert!((before.grid_import_kwh - 0.5).abs() < 1e-9);

        assert!(matches!(
            tracker.ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(11, 0),
                1.7e308
            ),
            Err(EnergyError::OutOfRange { field: "watts", .. })
        ));
        assert!(matches!(
            tracker.ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(11, 0),
                -1.7e308
            ),
            Err(EnergyError::OutOfRange { field: "watts", .. })
        ));
        assert!(matches!(
            tracker.ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(11, 0),
                1e20,
                false
            ),
            Err(EnergyError::OutOfRange { field: "kwh", .. })
        ));
        assert!(matches!(
            tracker.ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(11, 0),
                1e20,
                true
            ),
            Err(EnergyError::OutOfRange { field: "kwh", .. })
        ));

        // A cumulative jump that stays under the absolute cap must still trip the
        // per-delta bound and never reach the totals.
        assert!(matches!(
            tracker.ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(11, 0),
                5e11,
                true
            ),
            Err(EnergyError::OutOfRange {
                field: "delta_kwh",
                ..
            })
        ));

        let after = tracker.summary(true);
        assert_eq!(before, after);
        assert!(summary_is_finite(&after));
    }

    #[test]
    fn custom_limits_are_honoured_and_unusable_limits_fall_back() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600).with_limits(5_000.0, 2.0);
        assert!((tracker.max_abs_watts() - 5_000.0).abs() < 1e-9);
        assert!((tracker.max_delta_kwh() - 2.0).abs() < 1e-9);
        assert!(matches!(
            tracker.ingest_power("/m", EnergyRole::Solar, at(0, 0), 5_001.0),
            Err(EnergyError::OutOfRange { field: "watts", .. })
        ));
        assert!(matches!(
            tracker.ingest_energy("/m", EnergyRole::Solar, at(0, 0), 2.5, false),
            Err(EnergyError::OutOfRange {
                field: "delta_kwh",
                ..
            })
        ));

        // A NaN or negative bound must not silently disable the guard.
        let tracker = EnergyTracker::new(flat_tariff(), 3_600).with_limits(f64::NAN, -1.0);
        assert!((tracker.max_abs_watts() - DEFAULT_MAX_ABS_WATTS).abs() < 1e-9);
        assert!((tracker.max_delta_kwh() - DEFAULT_MAX_DELTA_KWH).abs() < 1e-9);
    }

    // -----------------------------------------------------------------------
    // H8: one Path, one count
    // -----------------------------------------------------------------------

    #[test]
    fn a_source_that_emits_both_schemas_counts_its_counter_only() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(10, 0),
                1_000.0,
            )
            .unwrap();
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(10, 30),
                1_000.0,
            )
            .unwrap();
        assert!((tracker.summary(false).grid_import_kwh - 0.5).abs() < 1e-9);

        // The counter takes over: 100 -> 103 kWh adds exactly 3 kWh.
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(11, 0),
                100.0,
                true,
            )
            .unwrap();
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(12, 0),
                103.0,
                true,
            )
            .unwrap();
        assert_eq!(
            tracker.source_mode("/meters/grid/import"),
            SourceIntegrationMode::EnergyCounter
        );

        // Two more power samples would add 2 kWh if they were still integrated.
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(13, 0),
                2_000.0,
            )
            .unwrap();
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(14, 0),
                2_000.0,
            )
            .unwrap();

        let summary = tracker.summary(true);
        assert!((summary.grid_import_kwh - 3.5).abs() < 1e-9);
        assert!((summary.import_cost - 0.35).abs() < 1e-9);
        let totals = summary.sources.get("/meters/grid/import").unwrap();
        assert!((totals.kwh_in - 3.5).abs() < 1e-9);
        assert_eq!(totals.last_watts, Some(2_000.0));
        assert_eq!(totals.samples, 6);
    }

    #[test]
    fn late_counter_baseline_cannot_charge_a_power_interval_twice() {
        let mut t = EnergyTracker::new(flat_tariff(), 3600);
        let role = EnergyRole::GridImport;
        t.ingest_power("/grid", role, at(10, 0), 1000.0).unwrap();
        t.ingest_power("/grid", role, at(10, 30), 1000.0).unwrap();
        t.ingest_energy("/grid", role, at(10, 0), 8.0, true)
            .unwrap();
        t.ingest_power("/grid", role, at(11, 0), 1000.0).unwrap();
        t.ingest_energy("/grid", role, at(11, 0), 9.0, true)
            .unwrap();
        assert_eq!(t.summary(false).grid_import_kwh, 1.0);
    }

    #[test]
    fn a_counter_first_source_never_integrates_power() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(10, 0),
                100.0,
                true,
            )
            .unwrap();
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(11, 0),
                103.0,
                true,
            )
            .unwrap();
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(12, 0),
                2_000.0,
            )
            .unwrap();
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(13, 0),
                2_000.0,
            )
            .unwrap();
        let summary = tracker.summary(true);
        assert!((summary.grid_import_kwh - 3.0).abs() < 1e-9);
        let totals = summary.sources.get("/meters/grid/import").unwrap();
        assert_eq!(totals.last_watts, Some(2_000.0));
        assert!((totals.kwh_in - 3.0).abs() < 1e-9);
    }

    // -----------------------------------------------------------------------
    // H9: counter ordering, jitter and resets
    // -----------------------------------------------------------------------

    #[test]
    fn counter_jitter_and_out_of_order_samples_add_nothing() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(0, 0),
                12_000.40,
                true,
            )
            .unwrap();
        assert!((tracker.summary(false).grid_import_kwh - 0.0).abs() < 1e-9);

        // A rounding wobble below the high-water mark must not dump 12 MWh into the totals.
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(1, 0),
                12_000.39,
                true,
            )
            .unwrap();
        assert!((tracker.summary(false).grid_import_kwh - 0.0).abs() < 1e-9);

        // The high-water mark survived, so the next increment is measured from it.
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(2, 0),
                12_000.50,
                true,
            )
            .unwrap();
        assert!((tracker.summary(false).grid_import_kwh - 0.10).abs() < 1e-6);

        // Out-of-order and duplicate timestamps are ignored entirely.
        let before = tracker.summary(true);
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(1, 30),
                12_500.0,
                true,
            )
            .unwrap();
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(2, 0),
                12_500.0,
                true,
            )
            .unwrap();
        let after = tracker.summary(true);
        assert_eq!(before, after);
        assert!((after.grid_import_kwh - 0.10).abs() < 1e-6);
    }

    #[test]
    fn a_genuine_counter_reset_still_counts_the_whole_reading() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(0, 0),
                100.0,
                true,
            )
            .unwrap();
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(1, 0),
                2.5,
                true,
            )
            .unwrap();
        assert!((tracker.summary(false).grid_import_kwh - 2.5).abs() < 1e-9);

        // Exactly half the previous reading is still treated as a reset.
        tracker
            .ingest_energy(
                "/meters/grid/import",
                EnergyRole::GridImport,
                at(2, 0),
                1.25,
                true,
            )
            .unwrap();
        assert!((tracker.summary(false).grid_import_kwh - 3.75).abs() < 1e-9);
    }

    // -----------------------------------------------------------------------
    // L8: sub-millisecond precision and safe zero-crossing detection
    // -----------------------------------------------------------------------

    #[test]
    fn sub_millisecond_intervals_are_integrated() {
        let mut tracker = EnergyTracker::new(flat_tariff(), 3_600);
        let start = at(10, 0);
        let end = start + Duration::microseconds(500);
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                start,
                7_200_000.0,
            )
            .unwrap();
        tracker
            .ingest_power(
                "/meters/grid/import",
                EnergyRole::GridImport,
                end,
                7_200_000.0,
            )
            .unwrap();
        // 7.2 MW for 500 us is 0.001 kWh; millisecond truncation would lose it entirely.
        assert!((tracker.summary(false).grid_import_kwh - 0.001).abs() < 1e-12);
    }

    #[test]
    fn sign_change_detection_survives_extreme_magnitudes() {
        assert!(sign_changed(2_000.0, -2_000.0));
        assert!(sign_changed(-2_000.0, 2_000.0));
        assert!(!sign_changed(2_000.0, 2_000.0));
        assert!(!sign_changed(0.0, 2_000.0));
        assert!(!sign_changed(0.0, -2_000.0));
        // The product of these underflows to -0.0, which would hide the crossing.
        assert!(sign_changed(1e-200, -1e-200));
        assert!(sign_changed(f64::MAX, -f64::MAX));
    }
}
