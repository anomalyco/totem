//! The deterministic, secret-free diagnostics support bundle.
//!
//! A bundle is assembled from an explicit allowlist of metadata fields only: adapter identity,
//! liveness policy, aggregate system health, bus telemetry, per-subject liveness rows and the
//! redaction report. Event payloads are never copied into it. Every string field is passed
//! through [`crate::redact::redact_text`] while the bundle is built, and serialization adds two
//! more layers: a [`crate::redact::redact_value`] pass over the re-parsed document, and a
//! fail-closed [`crate::redact::contains_secret_like`] self-check that refuses to emit anything
//! the detector still matches.
//!
//! # Path fields are scrubbed per segment
//!
//! `subject_path` is split on `/`, every segment is scrubbed on its own and the segments are
//! rejoined. Scrubbing a path as one string lets any redaction stage that can span segments
//! swallow the whole path and replace it with a single marker, which would leave a support bundle
//! unable to say *which* Thing is offline - the one thing it exists to answer. Per segment, a
//! secret inside one segment is replaced and every other segment stays readable. Splitting
//! preserves empty segments, so a path that needs no scrubbing comes back byte-for-byte
//! identical, and the joined result is bounded again (see `RedactionCounters::scrub_path`).
//!
//! Determinism: subject rows are sorted by `subject_path` (with the remaining fields as
//! tie-breakers, so the order never depends on the order of the input slice), no hash-ordered
//! collection is ever iterated, and the report counters are accumulated in a fixed field order.
//!
//! Counting rules for [`RedactionReport`]:
//!
//! - `redacted_fields` counts every scrubbed unit whose scrubbed value differs from its input and
//!   carries the redaction marker, i.e. a unit something was actually scrubbed out of. A path
//!   field is counted per segment, so a path with two scrubbed segments counts twice.
//! - `truncated_strings` counts every scrubbed unit whose input was longer than
//!   [`crate::redact::MAX_STRING_BYTES`] and whose scrubbed value is shorter than that input,
//!   i.e. a unit the redactor cut down to the maximum exported length. A path field contributes
//!   once per over-long segment, and once more when the rejoined path still exceeds the limit and
//!   is bounded as a whole.
//!
//! # Residual risk
//!
//! The fail-closed gate in [`DiagnosticsBundle::to_json_with_limit`] is unreachable through the
//! public API today: every string is scrubbed by [`crate::redact::redact_text`], which is a
//! guaranteed fixed point of its own stages, and [`crate::redact::redact_value`] scrubs the
//! re-parsed document again. The gate is kept as defence in depth for a string that reaches the
//! serializer without passing through the redactor at all, and it stays honest because the
//! bundle's own metadata (field names, pattern descriptions) is never secret-like.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{DiagnosticsError, DiagnosticsResult};
use crate::liveness::{LivenessPolicy, SubjectHealth};
use crate::redact::{
    contains_secret_like, redact_text, redact_value, redaction_patterns, MAX_STRING_BYTES, REDACTED,
};
use crate::schemas::SystemHealth;
use crate::telemetry::BusTelemetry;

/// Version of the bundle layout. Incremented whenever the field set changes shape.
pub const BUNDLE_VERSION: u32 = 1;

/// Version of the redaction policy this crate applies while building and serializing a bundle.
///
/// Bumped whenever the pattern set or the counting rules in [`crate::redact`] change, so a
/// support bundle always states which scrubbing rules produced it.
const REDACTION_POLICY_VERSION: u32 = 1;

/// What the exporter did to keep the bundle secret-free.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionReport {
    /// Version of the redaction policy that was applied.
    pub policy_version: u32,
    /// Human-readable list of the patterns that were scrubbed
    /// (see [`crate::redact::redaction_patterns`]).
    pub patterns: Vec<String>,
    /// Number of fields whose value was replaced by the redaction marker.
    pub redacted_fields: u32,
    /// Number of strings that were truncated to the maximum exported length.
    pub truncated_strings: u32,
}

/// A redacted diagnostics support bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsBundle {
    /// Layout version, always [`BUNDLE_VERSION`] for bundles produced by this crate.
    pub bundle_version: u32,
    /// Timestamp the bundle was generated at.
    pub generated_at: DateTime<Utc>,
    /// Name of the adapter that produced the bundle.
    pub adapter: String,
    /// Version of the adapter that produced the bundle.
    pub adapter_version: String,
    /// Liveness policy in force.
    pub policy: LivenessPolicy,
    /// Aggregate system health at generation time.
    pub system: SystemHealth,
    /// Bus telemetry at generation time.
    pub bus: BusTelemetry,
    /// Per-subject liveness rows, sorted by `subject_path`.
    pub subjects: Vec<SubjectHealth>,
    /// What the redactor did while producing this bundle.
    pub redaction: RedactionReport,
}

/// Running totals for [`RedactionReport`], accumulated in a fixed field order.
#[derive(Debug, Default)]
struct RedactionCounters {
    /// Fields something was scrubbed out of.
    redacted_fields: u32,
    /// Fields the redactor cut down to the maximum exported length.
    truncated_strings: u32,
}

impl RedactionCounters {
    /// Scrubs `input` and records what happened to it.
    ///
    /// The returned string is always the redactor's output, so no unscrubbed metadata can reach
    /// a bundle through this path.
    fn scrub(&mut self, input: &str) -> String {
        let scrubbed = redact_text(input);
        if scrubbed != input && scrubbed.contains(REDACTED) {
            self.redacted_fields = self.redacted_fields.saturating_add(1);
        }
        if input.len() > MAX_STRING_BYTES && scrubbed.len() < input.len() {
            self.truncated_strings = self.truncated_strings.saturating_add(1);
        }
        scrubbed
    }

    /// Scrubs an optional string field, leaving `None` untouched.
    fn scrub_optional(&mut self, input: Option<&str>) -> Option<String> {
        input.map(|value| self.scrub(value))
    }

    /// Scrubs a path-like field one segment at a time.
    ///
    /// `input` is split on `/`, every segment goes through [`RedactionCounters::scrub`] and the
    /// segments are rejoined with `/`. This keeps the shape of the path: a secret inside one
    /// segment is replaced while every other segment stays readable, so the bundle can still say
    /// which Thing a row belongs to. Scrubbing the path as a single string would let any stage
    /// that can span segments replace the whole path with one marker.
    ///
    /// Splitting on `/` keeps empty segments, so a path that needs no scrubbing comes back
    /// byte-for-byte identical (including a leading `/`).
    ///
    /// Nothing caps the rejoined result, because each segment is bounded on its own. An over-long
    /// path is therefore bounded here: the joined text goes through
    /// [`crate::redact::redact_text`] once more, which truncates it at
    /// [`MAX_STRING_BYTES`] and re-checks it. That pass cannot swallow the path either - no stage
    /// matches across a `/` (the high-entropy alphabet excludes it, and an assignment key cannot
    /// contain one) - so it only ever shortens an already scrubbed path. The truncation is counted
    /// once for the field; segments that were themselves truncated are already counted by
    /// [`RedactionCounters::scrub`].
    fn scrub_path(&mut self, input: &str) -> String {
        let mut joined = String::with_capacity(input.len());
        for (index, segment) in input.split('/').enumerate() {
            if index > 0 {
                joined.push('/');
            }
            joined.push_str(&self.scrub(segment));
        }
        if joined.len() <= MAX_STRING_BYTES {
            return joined;
        }
        let bounded = redact_text(&joined);
        if bounded.len() < joined.len() {
            self.truncated_strings = self.truncated_strings.saturating_add(1);
        }
        bounded
    }

    /// Returns the accumulated totals.
    fn into_report(self, patterns: Vec<String>) -> RedactionReport {
        RedactionReport {
            policy_version: REDACTION_POLICY_VERSION,
            patterns,
            redacted_fields: self.redacted_fields,
            truncated_strings: self.truncated_strings,
        }
    }
}

/// Total order over subject rows: `subject_path` first, then every remaining field as a
/// tie-breaker, so the sorted output never depends on the order of the input slice.
fn compare_subjects(left: &SubjectHealth, right: &SubjectHealth) -> std::cmp::Ordering {
    left.subject_path
        .cmp(&right.subject_path)
        .then_with(|| left.subject_thing_id.cmp(&right.subject_thing_id))
        .then_with(|| left.last_seen.cmp(&right.last_seen))
        .then_with(|| left.state.cmp(&right.state))
        .then_with(|| left.missed_intervals.cmp(&right.missed_intervals))
        .then_with(|| left.observed_events.cmp(&right.observed_events))
        .then_with(|| left.last_schema.cmp(&right.last_schema))
}

/// Copies one subject row, scrubbing its string fields.
///
/// Only liveness metadata is copied: state, timestamps and counters travel verbatim because they
/// are numbers, enums and timestamps, never strings and never event payloads.
///
/// `subject_path` goes through [`RedactionCounters::scrub_path`], so a path keeps its shape and
/// only the segments that carry something secret-like are replaced.
fn scrub_subject(subject: &SubjectHealth, counters: &mut RedactionCounters) -> SubjectHealth {
    SubjectHealth {
        subject_path: counters.scrub_path(&subject.subject_path),
        subject_thing_id: counters.scrub(&subject.subject_thing_id),
        state: subject.state,
        last_seen: subject.last_seen,
        missed_intervals: subject.missed_intervals,
        observed_events: subject.observed_events,
        last_schema: counters.scrub_optional(subject.last_schema.as_deref()),
    }
}

/// Builds a bundle from an explicit allowlist of metadata.
///
/// `subjects` is copied sorted by `subject_path` (deterministic for identical inputs), every
/// string field is passed through [`crate::redact::redact_text`] - path fields segment by segment,
/// see the module documentation - and [`RedactionReport::patterns`] is filled from
/// [`crate::redact::redaction_patterns`].
///
/// No event payload is read: only the arguments are used.
pub fn build_bundle(
    generated_at: DateTime<Utc>,
    adapter: &str,
    adapter_version: &str,
    policy: &LivenessPolicy,
    system: &SystemHealth,
    bus: &BusTelemetry,
    subjects: &[SubjectHealth],
) -> DiagnosticsBundle {
    let mut counters = RedactionCounters::default();

    // Fixed field order, so the report counters do not depend on anything but the inputs.
    let adapter_name = counters.scrub(adapter);
    let adapter_version = counters.scrub(adapter_version);

    let mut rows: Vec<SubjectHealth> = subjects
        .iter()
        .map(|subject| scrub_subject(subject, &mut counters))
        .collect();
    rows.sort_by(compare_subjects);

    // `LivenessPolicy`, `SystemHealth` and `BusTelemetry` hold no string fields today (only
    // numbers, enums and timestamps), so they are copied verbatim; any string they ever gain is
    // still scrubbed by the defence-in-depth `redact_value` pass in `to_json_with_limit`.
    let patterns = redaction_patterns()
        .iter()
        .map(|pattern| (*pattern).to_string())
        .collect();

    DiagnosticsBundle {
        bundle_version: BUNDLE_VERSION,
        generated_at,
        adapter: adapter_name,
        adapter_version,
        policy: policy.clone(),
        system: system.clone(),
        bus: bus.clone(),
        subjects: rows,
        redaction: counters.into_report(patterns),
    }
}

impl DiagnosticsBundle {
    /// Serializes the bundle as pretty JSON, failing closed on any remaining secret.
    ///
    /// Field order follows the struct declaration order and every vector is already sorted, so
    /// the output is byte-for-byte deterministic for identical inputs.
    ///
    /// Steps:
    ///
    /// 1. `serde_json::to_string_pretty` of the struct.
    /// 2. Re-parse the text and pass it through [`crate::redact::redact_value`] as a
    ///    defence-in-depth net.
    /// 3. Return [`crate::error::DiagnosticsError::RedactionFailed`] when
    ///    [`crate::redact::contains_secret_like`] still matches the result.
    ///
    /// This is [`DiagnosticsBundle::to_json_with_limit`] with an unbounded limit.
    pub fn to_json(&self) -> DiagnosticsResult<String> {
        self.to_json_with_limit(usize::MAX)
    }

    /// Same as [`DiagnosticsBundle::to_json`], plus a hard byte cap.
    ///
    /// Returns [`crate::error::DiagnosticsError::BundleTooLarge`] when the produced JSON is
    /// longer than `limit` bytes; the caller never receives a partial or oversized bundle.
    pub fn to_json_with_limit(&self, limit: usize) -> DiagnosticsResult<String> {
        let text = serde_json::to_string_pretty(self)?;

        // Defence in depth: re-parse the document and scrub it again, so a string that reached a
        // field without going through `build_bundle` cannot be emitted as it is. When the net
        // changes nothing the struct-ordered text is kept, which keeps the documented field
        // order; when it does change something, the scrubbed document is what gets emitted.
        let parsed: Value = serde_json::from_str(&text)?;
        let scrubbed = redact_value(&parsed);
        let text = if scrubbed == parsed {
            text
        } else {
            serde_json::to_string_pretty(&scrubbed)?
        };

        // Fail closed: anything the detector still matches means the bundle is never emitted.
        if contains_secret_like(&text) {
            return Err(DiagnosticsError::RedactionFailed(
                "secret-like content survived redaction".to_string(),
            ));
        }

        if text.len() > limit {
            return Err(DiagnosticsError::BundleTooLarge(format!(
                "{} bytes exceeds the limit of {} bytes",
                text.len(),
                limit
            )));
        }

        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::liveness::HealthState;

    fn at(text: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(text)
            .expect("static timestamp parses")
            .with_timezone(&Utc)
    }

    fn policy() -> LivenessPolicy {
        LivenessPolicy {
            stale_after_ms: 300_000,
            offline_after_ms: 1_800_000,
            expected_interval_ms: Some(60_000),
            max_tracked: 4_096,
        }
    }

    fn system() -> SystemHealth {
        SystemHealth {
            state: HealthState::Online,
            tracked_subjects: 2,
            online: 2,
            stale: 0,
            offline: 0,
            evicted_subjects: 0,
            observed_events: 12,
            uptime_ms: 3_600_000,
            evaluated_at: at("2026-01-01T00:00:00Z"),
        }
    }

    fn bus() -> BusTelemetry {
        BusTelemetry {
            observed_events: 12,
            observed_facts: 9,
            observed_requests: 2,
            observed_responses: 1,
            distinct_paths: 2,
            distinct_schemas: 2,
            first_seen: Some(at("2026-01-01T00:00:00Z")),
            last_seen: Some(at("2026-01-01T00:01:00Z")),
        }
    }

    fn subject(path: &str, state: HealthState) -> SubjectHealth {
        SubjectHealth {
            subject_path: path.to_string(),
            subject_thing_id: format!("thing-id-{path}"),
            state,
            last_seen: at("2026-01-01T00:00:30Z"),
            missed_intervals: 0,
            observed_events: 3,
            last_schema: Some("sensor.reading@1".to_string()),
        }
    }

    fn bundle(subjects: &[SubjectHealth]) -> DiagnosticsBundle {
        build_bundle(
            at("2026-01-01T00:02:00Z"),
            "totem-adapter-diagnostics",
            "0.1.0",
            &policy(),
            &system(),
            &bus(),
            subjects,
        )
    }

    #[test]
    fn subjects_are_sorted_by_path() {
        let input = [
            subject("/test/thing-c", HealthState::Offline),
            subject("/test/thing-a", HealthState::Online),
            subject("/test/thing-b", HealthState::Stale),
        ];
        let built = bundle(&input);
        let paths: Vec<&str> = built
            .subjects
            .iter()
            .map(|row| row.subject_path.as_str())
            .collect();
        assert_eq!(paths, ["/test/thing-a", "/test/thing-b", "/test/thing-c"]);
        // The non-string fields travel verbatim.
        assert_eq!(built.subjects[0].state, HealthState::Online);
        assert_eq!(built.subjects[2].state, HealthState::Offline);
        assert_eq!(built.subjects[1].observed_events, 3);
    }

    #[test]
    fn sort_does_not_depend_on_input_order() {
        let a = subject("/test/thing-a", HealthState::Online);
        let b = subject("/test/thing-b", HealthState::Stale);
        let forward = bundle(&[a.clone(), b.clone()]);
        let backward = bundle(&[b, a]);
        assert_eq!(forward, backward);
        assert_eq!(forward.to_json().ok(), backward.to_json().ok());
    }

    #[test]
    fn subject_string_fields_are_redacted_and_counted() {
        let mut row = subject("/test/192.0.2.10/thing-a", HealthState::Online);
        row.subject_thing_id = "thing@198.51.100.7".to_string();
        row.last_schema = Some("sensor.reading@1?api_key=abcdef".to_string());
        let built = bundle(&[row]);

        let scrubbed = &built.subjects[0];
        assert!(!scrubbed.subject_path.contains("192.0.2.10"));
        assert!(scrubbed.subject_path.contains(REDACTED));
        assert!(!scrubbed.subject_thing_id.contains("198.51.100.7"));
        assert!(scrubbed.subject_thing_id.contains(REDACTED));
        assert!(!scrubbed.last_schema.as_deref().unwrap_or("").contains("abcdef"));
        assert_eq!(built.redaction.redacted_fields, 3);
        assert_eq!(built.redaction.truncated_strings, 0);
    }

    #[test]
    fn adapter_identity_is_redacted_and_counted() {
        let built = build_bundle(
            at("2026-01-01T00:02:00Z"),
            "diag-192.0.2.5",
            "0.1.0+198.51.100.9",
            &policy(),
            &system(),
            &bus(),
            &[],
        );
        assert!(!built.adapter.contains("192.0.2.5"));
        assert!(built.adapter.contains(REDACTED));
        assert!(!built.adapter_version.contains("198.51.100.9"));
        assert!(built.adapter_version.contains(REDACTED));
        assert_eq!(built.redaction.redacted_fields, 2);
        assert!(built.subjects.is_empty());
    }

    #[test]
    fn long_strings_are_counted_as_truncated() {
        let long_path = format!("/test/{}", "a".repeat(MAX_STRING_BYTES + 256));
        let mut long_row = subject(&long_path, HealthState::Online);
        long_row.subject_thing_id = "thing-id-a".to_string();
        let built = bundle(&[long_row]);
        let row = &built.subjects[0];
        assert!(row.subject_path.len() < long_path.len());
        assert!(row.subject_path.len() <= MAX_STRING_BYTES);
        // Two truncations: the over-long segment is cut to the limit, and the rejoined path still
        // exceeds it because of the `/test/` prefix, so the field bound is applied once more.
        assert_eq!(built.redaction.truncated_strings, 2);
        assert_eq!(built.redaction.redacted_fields, 0);
    }

    #[test]
    fn a_path_is_scrubbed_segment_by_segment() {
        // One segment carries a high-entropy blob; every other segment must survive, so the row
        // still says which Thing it belongs to.
        let blob = "aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ5aB3";
        let mut row = subject(&format!("/test/thing-a/{blob}/thing-b"), HealthState::Online);
        row.subject_thing_id = "thing-id-a".to_string();
        let built = bundle(&[row]);
        assert_eq!(
            built.subjects[0].subject_path,
            format!("/test/thing-a/{REDACTED}/thing-b")
        );
        assert_eq!(built.redaction.redacted_fields, 1);
        let text = built.to_json().expect("bundle serializes");
        assert!(!text.contains(blob), "{text}");
        assert!(!contains_secret_like(&text), "{text}");
    }

    #[test]
    fn a_long_mixed_case_path_is_never_swallowed_whole() {
        // 40 or more characters mixing case and digits: as one string this is exactly the shape a
        // blob rule would collapse into a single marker, which would make the bundle useless.
        let path = "/test/Floor2/LivingRoom/CeilingLight-North1";
        let mut row = subject(path, HealthState::Online);
        row.subject_thing_id = "thing-id-a".to_string();
        let built = bundle(&[row]);
        assert_eq!(built.subjects[0].subject_path, path);
        assert_eq!(built.redaction.redacted_fields, 0);
        assert_eq!(built.redaction.truncated_strings, 0);
    }

    #[test]
    fn an_over_long_path_is_still_bounded() {
        // Per-segment scrubbing means no single unit caps the joined path, so the field bound is
        // re-applied to the rejoined text.
        let long_path = format!("/test/{}", vec!["segment"; 200].join("/"));
        assert!(long_path.len() > MAX_STRING_BYTES);
        let mut row = subject(&long_path, HealthState::Online);
        row.subject_thing_id = "thing-id-a".to_string();
        let built = bundle(&[row]);
        let scrubbed = &built.subjects[0].subject_path;
        assert!(
            scrubbed.len() <= MAX_STRING_BYTES,
            "the path field must stay bounded, got {} bytes",
            scrubbed.len()
        );
        assert_eq!(built.redaction.truncated_strings, 1);
        let text = built.to_json().expect("bundle serializes");
        assert!(!contains_secret_like(&text), "{text}");
    }

    #[test]
    fn report_is_filled_from_the_redactor() {
        let built = bundle(&[]);
        let expected: Vec<String> = redaction_patterns()
            .iter()
            .map(|pattern| (*pattern).to_string())
            .collect();
        assert_eq!(built.redaction.patterns, expected);
        assert_eq!(built.redaction.policy_version, REDACTION_POLICY_VERSION);
        assert_eq!(built.bundle_version, BUNDLE_VERSION);
        assert_eq!(built.policy, policy());
        assert_eq!(built.system, system());
        assert_eq!(built.bus, bus());
    }

    #[test]
    fn to_json_is_deterministic_and_secret_free() {
        let built = bundle(&[
            subject("/test/thing-b", HealthState::Stale),
            subject("/test/192.0.2.10/thing-a", HealthState::Online),
        ]);
        let first = built.to_json().expect("bundle serializes");
        let second = built.to_json().expect("bundle serializes twice");
        assert_eq!(first, second);
        assert!(!first.contains("192.0.2.10"));
        assert!(first.contains(REDACTED));
        assert!(!contains_secret_like(&first));
        assert!(first.contains("\"bundle_version\": 1"));
    }

    #[test]
    fn to_json_round_trips() {
        let built = bundle(&[subject("/test/thing-a", HealthState::Online)]);
        let text = built.to_json().expect("bundle serializes");
        let parsed: DiagnosticsBundle = serde_json::from_str(&text).expect("bundle parses back");
        assert_eq!(parsed, built);
    }

    #[test]
    fn to_json_with_limit_enforces_the_cap() {
        let built = bundle(&[subject("/test/thing-a", HealthState::Online)]);
        let text = built.to_json().expect("bundle serializes");

        let refused = built
            .to_json_with_limit(16)
            .expect_err("a tiny limit must refuse");
        assert!(matches!(refused, DiagnosticsError::BundleTooLarge(_)));
        assert_eq!(refused.code(), "bundle_too_large");

        let exact = built
            .to_json_with_limit(text.len())
            .expect("the exact length is allowed");
        assert_eq!(exact, text);

        let over = built
            .to_json_with_limit(text.len().saturating_sub(1))
            .expect_err("one byte short must refuse");
        assert!(matches!(over, DiagnosticsError::BundleTooLarge(_)));
    }

    #[test]
    fn defence_in_depth_net_scrubs_a_hand_built_bundle() {
        let mut built = bundle(&[subject("/test/thing-a", HealthState::Online)]);
        // A bundle that skipped `build_bundle`: the serializer's own net must still catch it.
        built.adapter = "Bearer abcdefghijklmnop".to_string();
        built.subjects[0].subject_path = "/test/192.0.2.99/thing-a".to_string();

        let text = built.to_json().expect("bundle serializes");
        assert!(!text.contains("abcdefghijklmnop"));
        assert!(!text.contains("192.0.2.99"));
        assert!(!contains_secret_like(&text));
    }

    #[test]
    fn empty_bundle_is_valid_json() {
        let built = bundle(&[]);
        let text = built.to_json().expect("empty bundle serializes");
        let value: Value = serde_json::from_str(&text).expect("empty bundle is JSON");
        assert!(value.get("subjects").is_some());
        assert!(value.get("policy").is_some());
        assert!(value.get("system").is_some());
        assert!(value.get("bus").is_some());
        assert!(value.get("redaction").is_some());
    }
}
