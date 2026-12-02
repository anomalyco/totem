//! Bounded bus telemetry: event counters, first/last seen timestamps and capped distinct
//! path/schema sets.
//!
//! The collector is pure in-memory adapter state. Distinct path and schema sets are held in
//! [`BTreeSet`]s (never hash-iterated) and stop growing at `max_distinct`, so memory stays
//! bounded no matter how much traffic crosses the bus.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Snapshot of bus telemetry, safe to embed in `system.health@1` and in a support bundle.
///
/// It contains counts and timestamps only: no paths, no schemas, no payloads and no secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusTelemetry {
    /// Total events observed (all kinds), saturating.
    pub observed_events: u64,
    /// Facts observed, saturating.
    pub observed_facts: u64,
    /// Requests observed, saturating.
    pub observed_requests: u64,
    /// Responses observed, saturating.
    pub observed_responses: u64,
    /// Number of distinct paths seen, capped at the collector's `max_distinct`.
    pub distinct_paths: usize,
    /// Number of distinct schema names seen, capped at the collector's `max_distinct`.
    pub distinct_schemas: usize,
    /// Earliest observed event timestamp.
    pub first_seen: Option<DateTime<Utc>>,
    /// Latest observed event timestamp.
    pub last_seen: Option<DateTime<Utc>>,
}

/// Kind of event a telemetry record refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryKind {
    /// An immutable observation (`EventKind::Fact`).
    Fact,
    /// A request to an owning adapter.
    Request,
    /// A correlated response to a request.
    Response,
    /// Anything else, including synthetic bus rejections.
    Other,
}

/// Bounded telemetry collector.
pub struct TelemetryCollector {
    /// Total events observed (saturating).
    observed_events: u64,
    /// Facts observed (saturating).
    observed_facts: u64,
    /// Requests observed (saturating).
    observed_requests: u64,
    /// Responses observed (saturating).
    observed_responses: u64,
    /// Earliest observed timestamp.
    first_seen: Option<DateTime<Utc>>,
    /// Latest observed timestamp.
    last_seen: Option<DateTime<Utc>>,
    /// Distinct paths, capped at `max_distinct`.
    paths: BTreeSet<String>,
    /// Distinct schema names, capped at `max_distinct`.
    schemas: BTreeSet<String>,
    /// Hard cap on the size of each distinct set.
    max_distinct: usize,
}

impl TelemetryCollector {
    /// Creates a collector whose distinct path and schema sets each hold at most `max_distinct`
    /// entries. A cap of `0` records no distinct values at all.
    pub fn new(max_distinct: usize) -> Self {
        Self {
            observed_events: 0,
            observed_facts: 0,
            observed_requests: 0,
            observed_responses: 0,
            first_seen: None,
            last_seen: None,
            paths: BTreeSet::new(),
            schemas: BTreeSet::new(),
            max_distinct,
        }
    }

    /// Records one observed event.
    ///
    /// Counters use `saturating_add`; `first_seen` becomes the minimum and `last_seen` the
    /// maximum observed timestamp; each distinct set stops growing once it holds
    /// `max_distinct` entries, so memory is never unbounded.
    pub fn record(&mut self, path: &str, schema: &str, kind: TelemetryKind, at: DateTime<Utc>) {
        self.observed_events = self.observed_events.saturating_add(1);
        match kind {
            TelemetryKind::Fact => {
                self.observed_facts = self.observed_facts.saturating_add(1);
            }
            TelemetryKind::Request => {
                self.observed_requests = self.observed_requests.saturating_add(1);
            }
            TelemetryKind::Response => {
                self.observed_responses = self.observed_responses.saturating_add(1);
            }
            TelemetryKind::Other => {}
        }

        self.first_seen = Some(match self.first_seen {
            Some(current) if current <= at => current,
            _ => at,
        });
        self.last_seen = Some(match self.last_seen {
            Some(current) if current >= at => current,
            _ => at,
        });

        // An insertion of an already-known value does not grow the set, so a full set simply
        // stops learning new values while still recognising the ones it holds.
        if self.paths.len() < self.max_distinct {
            self.paths.insert(path.to_string());
        }
        if self.schemas.len() < self.max_distinct {
            self.schemas.insert(schema.to_string());
        }
    }

    /// Returns the current telemetry snapshot.
    pub fn snapshot(&self) -> BusTelemetry {
        BusTelemetry {
            observed_events: self.observed_events,
            observed_facts: self.observed_facts,
            observed_requests: self.observed_requests,
            observed_responses: self.observed_responses,
            distinct_paths: self.paths.len(),
            distinct_schemas: self.schemas.len(),
            first_seen: self.first_seen,
            last_seen: self.last_seen,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a timestamp `ms` milliseconds after the Unix epoch.
    fn at(ms: i64) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(ms).unwrap_or(DateTime::<Utc>::MIN_UTC)
    }

    #[test]
    fn a_fresh_collector_is_empty() {
        let collector = TelemetryCollector::new(8);
        assert_eq!(collector.snapshot(), BusTelemetry::default());
        assert_eq!(collector.snapshot().first_seen, None);
        assert_eq!(collector.snapshot().last_seen, None);
    }

    #[test]
    fn counters_are_kept_per_kind() {
        let mut collector = TelemetryCollector::new(8);
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            at(10),
        );
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            at(20),
        );
        collector.record(
            "/test/thing-a",
            "switch.set.request@1",
            TelemetryKind::Request,
            at(30),
        );
        collector.record(
            "/test/thing-a",
            "switch.set.request@1",
            TelemetryKind::Response,
            at(40),
        );
        collector.record(
            "/test/thing-b",
            "bus.rejection@1",
            TelemetryKind::Other,
            at(50),
        );

        let snapshot = collector.snapshot();
        assert_eq!(snapshot.observed_events, 5);
        assert_eq!(snapshot.observed_facts, 2);
        assert_eq!(snapshot.observed_requests, 1);
        assert_eq!(snapshot.observed_responses, 1);
        assert_eq!(snapshot.distinct_paths, 2);
        assert_eq!(snapshot.distinct_schemas, 3);
        assert_eq!(snapshot.first_seen, Some(at(10)));
        assert_eq!(snapshot.last_seen, Some(at(50)));
    }

    #[test]
    fn first_and_last_seen_are_min_and_max() {
        let mut collector = TelemetryCollector::new(4);
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            at(500),
        );
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            at(100),
        );
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            at(900),
        );
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            at(300),
        );

        let snapshot = collector.snapshot();
        assert_eq!(snapshot.first_seen, Some(at(100)));
        assert_eq!(snapshot.last_seen, Some(at(900)));
    }

    #[test]
    fn distinct_sets_stop_growing_at_the_cap() {
        let mut collector = TelemetryCollector::new(2);
        collector.record("/test/thing-a", "schema.one@1", TelemetryKind::Fact, at(0));
        collector.record("/test/thing-b", "schema.two@1", TelemetryKind::Fact, at(0));
        collector.record(
            "/test/thing-c",
            "schema.three@1",
            TelemetryKind::Fact,
            at(0),
        );
        collector.record("/test/thing-d", "schema.four@1", TelemetryKind::Fact, at(0));

        let snapshot = collector.snapshot();
        assert_eq!(snapshot.distinct_paths, 2);
        assert_eq!(snapshot.distinct_schemas, 2);
        // Every event is still counted even though the sets are full.
        assert_eq!(snapshot.observed_events, 4);
        assert_eq!(snapshot.observed_facts, 4);
    }

    #[test]
    fn a_zero_cap_records_no_distinct_values() {
        let mut collector = TelemetryCollector::new(0);
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            at(0),
        );
        collector.record(
            "/test/thing-b",
            "sensor.other@1",
            TelemetryKind::Request,
            at(1),
        );

        let snapshot = collector.snapshot();
        assert_eq!(snapshot.distinct_paths, 0);
        assert_eq!(snapshot.distinct_schemas, 0);
        assert_eq!(snapshot.observed_events, 2);
        assert_eq!(snapshot.observed_facts, 1);
        assert_eq!(snapshot.observed_requests, 1);
    }

    #[test]
    fn re_recording_a_known_value_does_not_grow_the_set() {
        let mut collector = TelemetryCollector::new(1);
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            at(0),
        );
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            at(1),
        );
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            at(2),
        );

        let snapshot = collector.snapshot();
        assert_eq!(snapshot.distinct_paths, 1);
        assert_eq!(snapshot.distinct_schemas, 1);
        assert_eq!(snapshot.observed_events, 3);
    }

    #[test]
    fn counters_saturate_instead_of_wrapping() {
        let mut collector = TelemetryCollector::new(4);
        collector.observed_events = u64::MAX;
        collector.observed_facts = u64::MAX;
        collector.observed_requests = u64::MAX;
        collector.observed_responses = u64::MAX;

        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            at(0),
        );
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Request,
            at(1),
        );
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Response,
            at(2),
        );

        let snapshot = collector.snapshot();
        assert_eq!(snapshot.observed_events, u64::MAX);
        assert_eq!(snapshot.observed_facts, u64::MAX);
        assert_eq!(snapshot.observed_requests, u64::MAX);
        assert_eq!(snapshot.observed_responses, u64::MAX);
    }

    #[test]
    fn absurd_timestamps_never_panic() {
        let mut collector = TelemetryCollector::new(4);
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            DateTime::<Utc>::MAX_UTC,
        );
        collector.record(
            "/test/thing-a",
            "sensor.reading@1",
            TelemetryKind::Fact,
            DateTime::<Utc>::MIN_UTC,
        );

        let snapshot = collector.snapshot();
        assert_eq!(snapshot.first_seen, Some(DateTime::<Utc>::MIN_UTC));
        assert_eq!(snapshot.last_seen, Some(DateTime::<Utc>::MAX_UTC));
        assert_eq!(snapshot.observed_events, 2);
    }

    #[test]
    fn snapshot_is_deterministic_for_identical_input() {
        let build = || {
            let mut collector = TelemetryCollector::new(8);
            collector.record(
                "/test/thing-b",
                "sensor.reading@1",
                TelemetryKind::Fact,
                at(5),
            );
            collector.record(
                "/test/thing-a",
                "sensor.other@1",
                TelemetryKind::Request,
                at(3),
            );
            collector.snapshot()
        };
        assert_eq!(build(), build());
    }
}
