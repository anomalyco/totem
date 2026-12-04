//! Stateful energy accumulator: trapezoidal `power@1` accumulation and `energy@1` metering.
//!
//! The tracker is deliberately small and boring: it keeps a bounded map of sources,
//! integrates each admitted sample against the previous one, prices grid energy with
//! [`TariffSchedule::split_interval`], and keeps the taint flags of everything it ever
//! consumed so an emitted summary can never look trusted after an untrusted reading.

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Datelike, Duration, Utc};
use totem_adapter_sdk::SdkResult;
use totem_adapter_sdk::totem_core::Provenance;

use crate::schemas::{EnergyRole, EnergySummary, SourceTotals, TierTotals};
use crate::tariff::{TariffSchedule, TariffTier};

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceIntegrationMode {
    /// `power@1` readings are trapezoidally integrated and priced.
    PowerIntegrated,
    /// An `energy@1` counter is authoritative; `power@1` is telemetry only.
    EnergyCounter,
}

/// Internal per-source accumulator.
#[derive(Debug, Clone)]
struct TrackedSource {
    role: EnergyRole,
    mode: SourceIntegrationMode,
    last_watts: Option<f64>,
    last_ts: Option<DateTime<Utc>>,
    last_energy_ts: Option<DateTime<Utc>>,
    last_cumulative_kwh: Option<f64>,
    kwh_in: f64,
    kwh_out: f64,
    samples: u64,
}

impl TrackedSource {
    fn new(role: EnergyRole) -> Self {
        Self {
            role,
            mode: SourceIntegrationMode::PowerIntegrated,
            last_watts: None,
            last_ts: None,
            last_energy_ts: None,
            last_cumulative_kwh: None,
            kwh_in: 0.0,
            kwh_out: 0.0,
            samples: 0,
        }
    }

    fn totals(&self) -> SourceTotals {
        SourceTotals {
            role: self.role,
            last_watts: self.last_watts.map(finite_or_zero),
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
    tainted_by_external: bool,
    llm_derived: bool,
}

impl EnergyTracker {
    /// Creates an empty tracker for `tariff` with a stale-gap budget of `max_gap_secs`.
    pub fn new(tariff: TariffSchedule, max_gap_secs: i64) -> Self {
        Self {
            tariff,
            max_gap_secs,
            max_abs_watts: DEFAULT_MAX_ABS_WATTS,
            max_delta_kwh: DEFAULT_MAX_DELTA_KWH,
            sources: BTreeMap::new(),
            grid_import_kwh: 0.0,
            grid_export_kwh: 0.0,
            solar_kwh: 0.0,
            battery_charge_kwh: 0.0,
            battery_discharge_kwh: 0.0,
            ev_charge_kwh: 0.0,
            import_cost: 0.0,
            export_credit: 0.0,
            tier_breakdown: BTreeMap::new(),
            window_start: None,
            updated_at: None,
            tainted_by_external: false,
            llm_derived: false,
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
        self.sources.len()
    }

    /// Folds an incoming Event's provenance into the tracker's monotonic taint flags.
    pub fn note_provenance(&mut self, provenance: &Provenance) {
        self.tainted_by_external |= provenance.tainted_by_external;
        self.llm_derived |= provenance.llm_derived;
    }

    /// Returns `true` once any consumed reading was tainted by external input.
    pub fn tainted_by_external(&self) -> bool {
        self.tainted_by_external
    }

    /// Returns `true` once any consumed reading was produced by a language model.
    pub fn llm_derived(&self) -> bool {
        self.llm_derived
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

        if self.source_mode(source) == SourceIntegrationMode::EnergyCounter {
            self.record_telemetry(source, ts, watts);
            return Ok(());
        }

        let previous = self
            .sources
            .get(source)
            .and_then(|tracked| tracked.last_watts.zip(tracked.last_ts));
        let Some((previous_watts, previous_ts)) = previous else {
            self.record_power_sample(source, ts, watts);
            return Ok(());
        };

        if ts <= previous_ts {
            // Out-of-order sample: ignore it rather than rewinding the accumulator.
            return Ok(());
        }
        let gap_micros = duration_micros(ts.signed_duration_since(previous_ts));
        if gap_micros > self.max_gap_secs.saturating_mul(1_000_000) {
            self.record_power_sample(source, ts, watts);
            return Ok(());
        }

        let segments = power_segments(role, previous_ts, previous_watts, ts, watts);
        for (segment_start, segment_start_watts, segment_end, segment_end_watts) in segments {
            let splits = self.tariff.split_interval(segment_start, segment_end);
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
        self.ensure_source(source, role)?;

        // An `energy@1` counter is authoritative for this Path from now on, even if the
        // reading itself is later ignored as a duplicate.
        self.set_mode(source, SourceIntegrationMode::EnergyCounter);

        let previous_ts = self
            .sources
            .get(source)
            .and_then(|tracked| tracked.last_energy_ts);
        if let Some(previous_ts) = previous_ts {
            if ts <= previous_ts {
                // Duplicate or out-of-order counter sample: ignore it.
                return Ok(());
            }
        }

        let previous = self
            .sources
            .get(source)
            .and_then(|tracked| tracked.last_cumulative_kwh);
        let (delta, next_counter) = if !cumulative {
            (kwh, None)
        } else {
            match previous {
                None => (0.0, Some(kwh)),
                Some(previous) if kwh >= previous => (kwh - previous, Some(kwh)),
                // Genuine reset: the counter restarted near zero, so the whole reading
                // is new energy.
                Some(previous) if kwh <= previous * 0.5 => (kwh, Some(kwh)),
                // Minor wobble below the high-water mark: count nothing and keep the
                // high-water mark so the next real increment is measured from it.
                Some(previous) => (0.0, Some(previous)),
            }
        };

        if !delta.is_finite() {
            return Err(EnergyError::OutOfRange {
                field: "delta_kwh",
                value: delta,
                limit: self.max_delta_kwh,
            });
        }
        if delta > self.max_delta_kwh {
            return Err(EnergyError::OutOfRange {
                field: "delta_kwh",
                value: delta,
                limit: self.max_delta_kwh,
            });
        }

        if delta > 0.0 {
            let tier = self.tariff.tier_at(ts).clone();
            self.accumulate(source, role, &tier, delta)?;
        }

        if let Some(tracked) = self.sources.get_mut(source) {
            if let Some(counter) = next_counter {
                tracked.last_cumulative_kwh = Some(counter);
            }
            tracked.last_energy_ts = Some(ts);
            tracked.samples += 1;
        }
        self.touch(ts);
        Ok(())
    }

    /// Builds the immutable `energy.summary@1` payload for the current state.
    ///
    /// Every numeric field is scrubbed to a finite value, so a summary can never carry
    /// `NaN` or an infinity even if a caller mutated a public field.
    pub fn summary(&self, include_sources: bool) -> EnergySummary {
        let reference = self.updated_at.unwrap_or_else(Utc::now);
        let window_start = self.window_start.unwrap_or(reference);
        let active_tier = self.tariff.tier_at(reference);
        let grid_import_kwh = finite_or_zero(self.grid_import_kwh);
        let grid_export_kwh = finite_or_zero(self.grid_export_kwh);
        let solar_kwh = finite_or_zero(self.solar_kwh);
        let self_consumed_solar_kwh = finite_or_zero((solar_kwh - grid_export_kwh).max(0.0));
        let self_consumption_ratio = if solar_kwh <= 0.0 {
            0.0
        } else {
            finite_or_zero((self_consumed_solar_kwh / solar_kwh).clamp(0.0, 1.0))
        };
        let import_cost = finite_or_zero(self.import_cost);
        let export_credit = finite_or_zero(self.export_credit);
        let sources = if include_sources {
            self.sources
                .iter()
                .map(|(id, tracked)| (id.clone(), tracked.totals()))
                .collect()
        } else {
            BTreeMap::new()
        };
        let tier_breakdown = self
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
            battery_charge_kwh: finite_or_zero(self.battery_charge_kwh),
            battery_discharge_kwh: finite_or_zero(self.battery_discharge_kwh),
            ev_charge_kwh: finite_or_zero(self.ev_charge_kwh),
            net_grid_kwh: finite_or_zero(grid_import_kwh - grid_export_kwh),
            self_consumed_solar_kwh,
            self_consumption_ratio,
            import_cost,
            export_credit,
            net_cost: finite_or_zero(import_cost - export_credit),
            currency: self.tariff.currency.clone(),
            active_tariff_tier: active_tier.name.clone(),
            active_import_rate_per_kwh: finite_or_zero(active_tier.import_rate_per_kwh),
            active_export_rate_per_kwh: finite_or_zero(active_tier.export_rate_per_kwh),
            tier_breakdown,
            sources,
        }
    }

    /// Returns the accumulation mode currently in force for `source`.
    pub fn source_mode(&self, source: &str) -> SourceIntegrationMode {
        self.sources
            .get(source)
            .map_or(SourceIntegrationMode::PowerIntegrated, |tracked| {
                tracked.mode
            })
    }

    fn set_mode(&mut self, source: &str, mode: SourceIntegrationMode) {
        if let Some(tracked) = self.sources.get_mut(source) {
            tracked.mode = mode;
        }
    }

    fn ensure_source(&mut self, source: &str, role: EnergyRole) -> Result<(), EnergyError> {
        if let Some(existing) = self.sources.get(source) {
            if existing.role != role {
                return Err(EnergyError::RoleConflict {
                    source: source.to_string(),
                    existing: existing.role,
                    incoming: role,
                });
            }
            return Ok(());
        }
        if self.sources.len() >= MAX_TRACKED_SOURCES {
            return Err(EnergyError::TooManySources {
                limit: MAX_TRACKED_SOURCES,
            });
        }
        self.sources
            .insert(source.to_string(), TrackedSource::new(role));
        Ok(())
    }

    fn record_power_sample(&mut self, source: &str, ts: DateTime<Utc>, watts: f64) {
        if let Some(tracked) = self.sources.get_mut(source) {
            tracked.last_watts = Some(watts);
            tracked.last_ts = Some(ts);
            tracked.samples += 1;
        }
        self.touch(ts);
    }

    /// Refreshes live telemetry for a source whose energy comes from a counter.
    ///
    /// No kWh and no cost are added here: the `energy@1` counter already covers them.
    fn record_telemetry(&mut self, source: &str, ts: DateTime<Utc>, watts: f64) {
        if let Some(tracked) = self.sources.get_mut(source) {
            tracked.last_watts = Some(watts);
            tracked.last_ts = Some(match tracked.last_ts {
                Some(previous) => previous.max(ts),
                None => ts,
            });
            tracked.samples += 1;
        }
        self.touch(ts);
    }

    fn touch(&mut self, ts: DateTime<Utc>) {
        self.window_start = Some(match self.window_start {
            Some(current) => current.min(ts),
            None => ts,
        });
        self.updated_at = Some(match self.updated_at {
            Some(current) => current.max(ts),
            None => ts,
        });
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
        let counts_in = match role {
            EnergyRole::GridImport
            | EnergyRole::Solar
            | EnergyRole::BatteryCharge
            | EnergyRole::EvCharger => true,
            EnergyRole::GridExport | EnergyRole::BatteryDischarge => false,
            EnergyRole::GridNet | EnergyRole::BatteryNet => return Ok(()),
        };

        let group_total = match role {
            EnergyRole::GridImport => self.grid_import_kwh,
            EnergyRole::GridExport => self.grid_export_kwh,
            EnergyRole::Solar => self.solar_kwh,
            EnergyRole::BatteryCharge => self.battery_charge_kwh,
            EnergyRole::BatteryDischarge => self.battery_discharge_kwh,
            EnergyRole::EvCharger => self.ev_charge_kwh,
            EnergyRole::GridNet | EnergyRole::BatteryNet => 0.0,
        };
        let group_total = ensure_finite(group_total + kwh, "group_kwh", ABSOLUTE_MAX_KWH)?;

        // Money and per-tier totals only exist for the two grid roles.
        let money = match role {
            EnergyRole::GridImport => {
                let cost = ensure_finite(
                    kwh * tier.import_rate_per_kwh,
                    "import_cost",
                    self.max_delta_kwh,
                )?;
                let total =
                    ensure_finite(self.import_cost + cost, "import_cost", ABSOLUTE_MAX_KWH)?;
                let tier_now = self
                    .tier_breakdown
                    .get(&tier.name)
                    .cloned()
                    .unwrap_or_default();
                let tier_kwh = ensure_finite(
                    tier_now.import_kwh + kwh,
                    "tier_import_kwh",
                    ABSOLUTE_MAX_KWH,
                )?;
                let tier_money = ensure_finite(
                    tier_now.import_cost + cost,
                    "tier_import_cost",
                    ABSOLUTE_MAX_KWH,
                )?;
                Some((total, tier_kwh, tier_money))
            }
            EnergyRole::GridExport => {
                let credit = ensure_finite(
                    kwh * tier.export_rate_per_kwh,
                    "export_credit",
                    self.max_delta_kwh,
                )?;
                let total = ensure_finite(
                    self.export_credit + credit,
                    "export_credit",
                    ABSOLUTE_MAX_KWH,
                )?;
                let tier_now = self
                    .tier_breakdown
                    .get(&tier.name)
                    .cloned()
                    .unwrap_or_default();
                let tier_kwh = ensure_finite(
                    tier_now.export_kwh + kwh,
                    "tier_export_kwh",
                    ABSOLUTE_MAX_KWH,
                )?;
                let tier_money = ensure_finite(
                    tier_now.export_credit + credit,
                    "tier_export_credit",
                    ABSOLUTE_MAX_KWH,
                )?;
                Some((total, tier_kwh, tier_money))
            }
            _ => None,
        };

        let source_total = match self.sources.get(source) {
            Some(tracked) => {
                let current = if counts_in {
                    tracked.kwh_in
                } else {
                    tracked.kwh_out
                };
                Some(ensure_finite(
                    current + kwh,
                    "source_kwh",
                    ABSOLUTE_MAX_KWH,
                )?)
            }
            None => None,
        };

        // Commit only once every candidate is known to be finite.
        match role {
            EnergyRole::GridImport => self.grid_import_kwh = group_total,
            EnergyRole::GridExport => self.grid_export_kwh = group_total,
            EnergyRole::Solar => self.solar_kwh = group_total,
            EnergyRole::BatteryCharge => self.battery_charge_kwh = group_total,
            EnergyRole::BatteryDischarge => self.battery_discharge_kwh = group_total,
            EnergyRole::EvCharger => self.ev_charge_kwh = group_total,
            EnergyRole::GridNet | EnergyRole::BatteryNet => {}
        }
        if let Some((total, tier_kwh, tier_money)) = money {
            let entry = self.tier_breakdown.entry(tier.name.clone()).or_default();
            match role {
                EnergyRole::GridImport => {
                    self.import_cost = total;
                    entry.import_kwh = tier_kwh;
                    entry.import_cost = tier_money;
                }
                EnergyRole::GridExport => {
                    self.export_credit = total;
                    entry.export_kwh = tier_kwh;
                    entry.export_credit = tier_money;
                }
                _ => {}
            }
        }
        if let (Some(total), Some(tracked)) = (source_total, self.sources.get_mut(source)) {
            if counts_in {
                tracked.kwh_in = total;
            } else {
                tracked.kwh_out = total;
            }
        }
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
        return Err(totem_adapter_sdk::SdkError::handler(
            "invalid_energy_config",
            "max_gap_secs must be a positive number of seconds",
        ));
    }
    Ok(())
}

/// Validates the configured magnitude bounds.
pub(crate) fn validate_limits(max_abs_watts: f64, max_delta_kwh: f64) -> SdkResult<()> {
    if !max_abs_watts.is_finite() || max_abs_watts <= 0.0 {
        return Err(totem_adapter_sdk::SdkError::handler(
            "invalid_energy_config",
            "max_abs_watts must be a finite, positive number of watts",
        ));
    }
    if !max_delta_kwh.is_finite() || max_delta_kwh <= 0.0 {
        return Err(totem_adapter_sdk::SdkError::handler(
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
            totem_adapter_sdk::totem_core::Origin::ExternalUntrusted,
        ));
        assert!(tracker.tainted_by_external());
        tracker.note_provenance(&Provenance::from_origin(totem_adapter_sdk::totem_core::Origin::Adapter));
        assert!(tracker.tainted_by_external());
        assert!(!tracker.llm_derived());
        tracker.note_provenance(&Provenance::from_origin(totem_adapter_sdk::totem_core::Origin::LlmDerived));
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
