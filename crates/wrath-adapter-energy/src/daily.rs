//! Provider-reported daily energy rollups (`energy_daily@1`).
//!
//! Unlike live `power@1` samples or cumulative `energy@1` counters, cloud solar
//! providers (such as Sunrun, SolarEdge, Tesla, and Enphase Cloud) often publish
//! pre-aggregated home-local calendar-day totals that arrive late or get revised
//! retroactively. Each `(date, source)` entry replaces its previous value rather
//! than adding to it, preventing double-counting.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use wrath_adapter_sdk::schemas::EnergyDaily;

use crate::integrator::{EnergyError, ABSOLUTE_MAX_KWH};

/// Maximum number of distinct home-local calendar dates kept in the in-memory
/// daily ledger and checkpoint (older history stays in the recorder).
pub const MAX_RETAINED_DAILY_DATES: usize = 14;

/// Maximum number of distinct daily sources kept per date.
pub const MAX_DAILY_SOURCES_PER_DATE: usize = 16;

/// Oldest calendar date accepted relative to the home's current local date.
pub const MAX_DAILY_BACKFILL_DAYS: i64 = 370;

const VALID_CADENCES: &[&str] = &["5m", "15m", "1h", "daily"];

/// Rolling, checkpoint-serializable map of `YYYY-MM-DD -> source -> EnergyDaily`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DailyLedger {
    /// Outer key is home-local `YYYY-MM-DD`; inner key is the trusted source name.
    #[serde(default)]
    days: BTreeMap<String, BTreeMap<String, EnergyDaily>>,
}

impl DailyLedger {
    /// Validates and idempotently upserts a provider-reported daily rollup.
    ///
    /// Returns `Ok(true)` if the ledger changed, `Ok(false)` if the row was an
    /// identical replay or superseded by a newer/finalized row.
    ///
    /// The caller supplies `trusted_source` (derived from the emitting bus `Path`
    /// rather than trusting `row.source` verbatim).
    pub fn ingest(
        &mut self,
        mut row: EnergyDaily,
        trusted_source: &str,
        home_today: NaiveDate,
        now: DateTime<Utc>,
        expected_zone: Option<&str>,
    ) -> Result<bool, EnergyError> {
        let source = trusted_source.trim();
        if source.is_empty() || source.len() > 256 {
            return Err(EnergyError::InvalidReading(
                "daily energy source must be non-empty".to_string(),
            ));
        }
        let date = NaiveDate::parse_from_str(row.date.trim(), "%Y-%m-%d").map_err(|_| {
            EnergyError::InvalidReading(format!("invalid daily energy date '{}'", row.date))
        })?;
        let earliest = home_today - Duration::days(MAX_DAILY_BACKFILL_DAYS);
        // Allow +1 day only to absorb harmless timezone skew if the hub runs without an IANA zone.
        let latest = if expected_zone.is_some() {
            home_today
        } else {
            home_today + Duration::days(1)
        };
        if date < earliest || date > latest {
            return Err(EnergyError::InvalidReading(format!(
                "daily energy date '{}' is outside {}..={}",
                row.date, earliest, latest
            )));
        }
        let tz = row.timezone.trim();
        if tz.is_empty() || tz.len() > 64 {
            return Err(EnergyError::InvalidReading(
                "daily energy timezone is required".to_string(),
            ));
        }
        if let Some(expected) = expected_zone {
            if tz != expected && !tz.eq_ignore_ascii_case("UTC") {
                return Err(EnergyError::InvalidReading(format!(
                    "daily energy timezone '{}' does not match hub zone '{}'",
                    tz, expected
                )));
            }
        }
        let starts_at = parse_rfc3339("starts_at", &row.starts_at)?;
        let ends_at = parse_rfc3339("ends_at", &row.ends_at)?;
        let span_secs = (ends_at - starts_at).num_seconds();
        // A calendar day is 24h (23h or 25h across DST transitions; allow 22h..=26h margin).
        if !(79_200..=93_600).contains(&span_secs) {
            return Err(EnergyError::InvalidReading(format!(
                "daily energy span {}s is not a single calendar day",
                span_secs
            )));
        }
        // Verify starts_at anchors near the declared calendar date (all valid IANA offsets fit in -12..=+14h).
        let utc_midnight = date
            .and_hms_opt(0, 0, 0)
            .expect("valid midnight")
            .and_utc();
        let anchor_diff = (starts_at - utc_midnight).num_seconds();
        if !(-54_000..=54_000).contains(&anchor_diff) {
            return Err(EnergyError::InvalidReading(format!(
                "daily energy starts_at '{}' does not match date '{}'",
                row.starts_at, row.date
            )));
        }
        let incoming_updated = parse_rfc3339("updated_at", &row.updated_at)?;
        if incoming_updated > now + Duration::seconds(300) {
            return Err(EnergyError::InvalidReading(format!(
                "daily energy updated_at '{}' is in the future",
                row.updated_at
            )));
        }
        if !VALID_CADENCES.contains(&row.cadence.as_str()) {
            return Err(EnergyError::InvalidReading(format!(
                "unsupported daily energy cadence '{}'",
                row.cadence
            )));
        }

        let metrics = [
            ("solar_kwh", row.solar_kwh),
            ("consumption_kwh", row.consumption_kwh),
            ("grid_import_kwh", row.grid_import_kwh),
            ("grid_export_kwh", row.grid_export_kwh),
            ("self_consumed_kwh", row.self_consumed_kwh),
            ("battery_charge_kwh", row.battery_charge_kwh),
            ("battery_discharge_kwh", row.battery_discharge_kwh),
        ];
        let mut any_present = false;
        for (name, val) in metrics {
            if let Some(v) = val {
                any_present = true;
                if !v.is_finite() || v < 0.0 || v > ABSOLUTE_MAX_KWH {
                    return Err(EnergyError::InvalidReading(format!(
                        "daily energy field '{name}' out of range: {v}"
                    )));
                }
            }
        }
        if !any_present {
            return Err(EnergyError::InvalidReading(
                "daily energy row must carry at least one kWh field".to_string(),
            ));
        }

        // Bind source and normalized date so a payload cannot spoof another adapter.
        row.date = date.format("%Y-%m-%d").to_string();
        row.timezone = tz.to_string();
        row.source = source.to_string();

        let date_key = row.date.clone();
        let entry = self.days.entry(date_key).or_default();
        if let Some(existing) = entry.get(source) {
            if *existing == row {
                return Ok(false);
            }
            let existing_updated = parse_rfc3339("updated_at", &existing.updated_at)
                .unwrap_or(DateTime::<Utc>::MIN_UTC);
            // A provisional (incomplete) update never overwrites a finalized day.
            if existing.complete && !row.complete {
                return Ok(false);
            }
            // Otherwise accept a completion upgrade or a newer/equal timestamp.
            if !(!existing.complete && row.complete) && incoming_updated < existing_updated {
                return Ok(false);
            }
        } else if entry.len() >= MAX_DAILY_SOURCES_PER_DATE {
            return Err(EnergyError::TooManySources {
                limit: MAX_DAILY_SOURCES_PER_DATE,
            });
        }

        entry.insert(source.to_string(), row);
        self.prune();
        Ok(true)
    }

    /// Returns the single winning daily rollup for `date` without summing across sources.
    ///
    /// Preference order: finalized (`complete: true`) over provisional, earlier entry in
    /// `precedence` (exact source match), then newest `updated_at`, then lexicographic source.
    pub fn winner_for(&self, date: NaiveDate, precedence: &[String]) -> Option<EnergyDaily> {
        let key = date.format("%Y-%m-%d").to_string();
        let by_source = self.days.get(&key)?;
        by_source
            .values()
            .max_by(|a, b| {
                let rank = |src: &str| {
                    precedence
                        .iter()
                        .position(|p| p == src)
                        .unwrap_or(usize::MAX)
                };
                a.complete
                    .cmp(&b.complete)
                    .then_with(|| rank(&b.source).cmp(&rank(&a.source)))
                    .then_with(|| {
                        let ta = parse_rfc3339("updated_at", &a.updated_at).unwrap_or(DateTime::<Utc>::MIN_UTC);
                        let tb = parse_rfc3339("updated_at", &b.updated_at).unwrap_or(DateTime::<Utc>::MIN_UTC);
                        ta.cmp(&tb)
                    })
                    .then_with(|| b.source.cmp(&a.source))
            })
            .cloned()
    }

    /// Returns the number of calendar dates retained in memory.
    pub fn len_dates(&self) -> usize {
        self.days.len()
    }

    /// Drops the oldest dates once the retained map exceeds [`MAX_RETAINED_DAILY_DATES`].
    fn prune(&mut self) {
        while self.days.len() > MAX_RETAINED_DAILY_DATES {
            if let Some(oldest) = self.days.keys().next().cloned() {
                self.days.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

fn parse_rfc3339(field: &str, raw: &str) -> Result<DateTime<Utc>, EnergyError> {
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| EnergyError::InvalidReading(format!("invalid {field} timestamp '{raw}'")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(date: &str, solar: f64, complete: bool, updated: &str) -> EnergyDaily {
        EnergyDaily {
            date: date.to_string(),
            timezone: "America/Los_Angeles".to_string(),
            starts_at: format!("{date}T08:00:00Z"),
            ends_at: format!(
                "{}T08:00:00Z",
                NaiveDate::parse_from_str(date, "%Y-%m-%d").unwrap() + Duration::days(1)
            ),
            source: "spoofed".to_string(),
            cadence: "daily".to_string(),
            complete,
            updated_at: updated.to_string(),
            solar_kwh: Some(solar),
            consumption_kwh: None,
            grid_import_kwh: None,
            grid_export_kwh: None,
            self_consumed_kwh: None,
            battery_charge_kwh: None,
            battery_discharge_kwh: None,
        }
    }

    #[test]
    fn replaces_idempotently_and_protects_finalized_days() {
        let mut ledger = DailyLedger::default();
        let today = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-18T12:00:00Z").unwrap().with_timezone(&Utc);
        let z = Some("America/Los_Angeles");

        let r1 = sample("2026-12-17", 24.5, false, "2026-12-17T23:00:00Z");
        assert!(ledger.ingest(r1.clone(), "/sunrun/site", today, now, z).unwrap());
        // Replay is a no-op.
        assert!(!ledger.ingest(r1, "/sunrun/site", today, now, z).unwrap());
        // Finalized replaces provisional.
        let r2 = sample("2026-12-17", 25.1, true, "2026-12-18T09:00:00Z");
        assert!(ledger.ingest(r2, "/sunrun/site", today, now, z).unwrap());
        // Provisional cannot overwrite finalized even with a newer timestamp.
        let r3 = sample("2026-12-17", 19.0, false, "2026-12-18T10:00:00Z");
        assert!(!ledger.ingest(r3, "/sunrun/site", today, now, z).unwrap());
        let win = ledger
            .winner_for(NaiveDate::from_ymd_opt(2026, 12, 17).unwrap(), &[])
            .unwrap();
        assert_eq!(win.solar_kwh, Some(25.1));
        assert_eq!(win.source, "/sunrun/site");
    }

    #[test]
    fn rejects_negative_and_empty_rows() {
        let mut ledger = DailyLedger::default();
        let today = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-18T12:00:00Z").unwrap().with_timezone(&Utc);
        let mut neg = sample("2026-12-18", -1.0, false, "2026-12-18T12:00:00Z");
        assert!(ledger.ingest(neg.clone(), "/sunrun/site", today, now, None).is_err());
        neg.solar_kwh = None;
        assert!(ledger.ingest(neg, "/sunrun/site", today, now, None).is_err());
    }

    #[test]
    fn picks_single_winner_by_precedence_and_prunes() {
        let mut ledger = DailyLedger::default();
        let today = NaiveDate::from_ymd_opt(2026, 12, 18).unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-18T12:00:00Z").unwrap().with_timezone(&Utc);
        ledger
            .ingest(
                sample("2026-12-18", 20.0, false, "2026-12-18T12:00:00Z"),
                "/sunrun/site",
                today,
                now,
                None,
            )
            .unwrap();
        ledger
            .ingest(
                sample("2026-12-18", 21.3, false, "2026-12-18T11:55:00Z"),
                "/solar/roof",
                today,
                now,
                None,
            )
            .unwrap();
        let win = ledger
            .winner_for(today, &["/solar/roof".to_string(), "/sunrun/site".to_string()])
            .unwrap();
        assert_eq!(win.source, "/solar/roof");
        assert_eq!(win.solar_kwh, Some(21.3));

        for d in 1..=20 {
            let day = (today - Duration::days(d)).format("%Y-%m-%d").to_string();
            ledger
                .ingest(sample(&day, 10.0, true, "2026-12-18T12:00:00Z"), "/sunrun/site", today, now, None)
                .unwrap();
        }
        assert_eq!(ledger.len_dates(), MAX_RETAINED_DAILY_DATES);
    }
}
