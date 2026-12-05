//! Connection health an adapter reports about itself, as a retained `adapter.health@1` Fact.
//!
//! An adapter whose task keeps running while its device or service is unreachable (it
//! reconnects or polls again on its own) looks healthy to anything that only watches the
//! task. This module lets it say otherwise: it publishes `adapter.health@1` on a small
//! Thing at `<owned_prefix>/connection`:
//!
//! ```json
//! {"adapter": "shelly-kitchen", "status": "disconnected",
//!  "reason": "connection refused", "retry_at_ms": 1796300030000}
//! ```
//!
//! `status` is `running`, `degraded` (working, but not fully) or `disconnected` (not
//! working; the adapter keeps trying). `reason` is the cause as the adapter knows it; the
//! hub rewords it before people see it. `retry_at_ms` is when the adapter tries next, if it
//! knows.
//!
//! [`HealthTracker`] is the pure part: it folds successes and failures into reports and
//! only yields one when something changed, so a device that keeps failing publishes once.
//! [`publish_health`] is the effect: it mounts the Thing on first use and emits the Fact.

use serde::{Deserialize, Serialize};
use totem_core::{
    AdapterContext, CoreError, Event, GrantTarget, Origin, Path, PathGlob, SchemaName,
    SchemaPattern, ThingId,
};

/// Leaf under the adapter's `owned_prefix` where its health is published.
pub const HEALTH_THING_LEAF: &str = "connection";

/// Longest `reason` kept, in characters.
const MAX_REASON_CHARS: usize = 300;

/// Whether an adapter's connection works.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    /// Connected and working.
    Running,
    /// Working, but not fully (for example one of several devices does not answer).
    Degraded,
    /// Not working; the adapter keeps trying on its own.
    Disconnected,
}

/// The `adapter.health@1` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    /// Adapter name from its manifest.
    pub adapter: String,
    pub status: HealthStatus,
    /// Why it is degraded or disconnected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Unix milliseconds of the next attempt, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at_ms: Option<i64>,
}

impl HealthReport {
    /// A working connection.
    pub fn running(adapter: impl Into<String>) -> Self {
        Self {
            adapter: adapter.into(),
            status: HealthStatus::Running,
            reason: None,
            retry_at_ms: None,
        }
    }

    /// A connection that is down, with its cause.
    pub fn disconnected(adapter: impl Into<String>, reason: impl AsRef<str>) -> Self {
        Self {
            adapter: adapter.into(),
            status: HealthStatus::Disconnected,
            reason: Some(clip_reason(reason.as_ref())),
            retry_at_ms: None,
        }
    }

    /// A connection that works only in part, with what is missing.
    pub fn degraded(adapter: impl Into<String>, reason: impl AsRef<str>) -> Self {
        Self {
            adapter: adapter.into(),
            status: HealthStatus::Degraded,
            reason: Some(clip_reason(reason.as_ref())),
            retry_at_ms: None,
        }
    }

    /// Adds when the next attempt is due.
    pub fn with_retry_at_ms(mut self, retry_at_ms: i64) -> Self {
        self.retry_at_ms = Some(retry_at_ms);
        self
    }
}

fn clip_reason(reason: &str) -> String {
    reason
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_REASON_CHARS)
        .collect()
}

/// Folds the outcome of each connection attempt into health reports.
///
/// The first outcome always yields a report. After that a report is yielded only when the
/// status changes, or the reason of a failure changes, so a device that keeps failing in
/// the same way is reported once.
#[derive(Debug, Clone)]
pub struct HealthTracker {
    adapter: String,
    last: Option<HealthReport>,
}

impl HealthTracker {
    /// A tracker for the adapter named `adapter`.
    pub fn new(adapter: impl Into<String>) -> Self {
        Self {
            adapter: adapter.into(),
            last: None,
        }
    }

    /// An attempt worked.
    pub fn succeeded(&mut self) -> Option<HealthReport> {
        self.record(HealthReport::running(self.adapter.clone()))
    }

    /// An attempt failed with `reason`.
    pub fn failed(&mut self, reason: impl AsRef<str>) -> Option<HealthReport> {
        self.record(HealthReport::disconnected(self.adapter.clone(), reason))
    }

    /// The device answered, but is not what it was entered as: `reason` says what it answered
    /// as, starting with "It" (the hub puts the device's name there).
    pub fn answered_otherwise(&mut self, reason: impl AsRef<str>) -> Option<HealthReport> {
        self.record(HealthReport::degraded(self.adapter.clone(), reason))
    }

    /// Records any report, yielding it when it differs from the last one.
    pub fn record(&mut self, report: HealthReport) -> Option<HealthReport> {
        if self.last.as_ref() == Some(&report) {
            return None;
        }
        self.last = Some(report.clone());
        Some(report)
    }

    /// The last report recorded.
    pub fn last(&self) -> Option<&HealthReport> {
        self.last.as_ref()
    }
}

/// Called by a shared transport helper (SSE, TCP JSON, ...) with the outcome of each attempt to
/// reach the device: `Ok(())` once connected, `Err(reason)` when it could not connect or the
/// connection dropped. [`crate::AdapterRuntime::connection_report`] builds one that feeds the
/// adapter's health.
pub type ConnectionReport = std::sync::Arc<dyn Fn(Result<(), String>) + Send + Sync>;

/// A [`ConnectionReport`] for an adapter that has only its [`AdapterContext`]: each outcome goes
/// through one [`HealthTracker`] and only changes are published.
pub fn connection_report_for(ctx: &AdapterContext) -> ConnectionReport {
    let ctx = ctx.clone();
    let tracker = parking_lot::Mutex::new(HealthTracker::new(ctx.manifest().name.clone()));
    std::sync::Arc::new(move |outcome: Result<(), String>| {
        let report = match outcome {
            Ok(()) => tracker.lock().succeeded(),
            Err(reason) => tracker.lock().failed(reason),
        };
        if let Some(report) = report {
            publish_health_quietly(&ctx, &report);
        }
    })
}

/// Most devices one adapter tracks separately; beyond this a new device is folded into the
/// adapter as a whole.
pub const MAX_HEALTH_PARTS: usize = 256;

/// Folds the health of the several devices one adapter talks to into one report.
///
/// Every device answering is `running`; some not answering is `degraded`, naming how many and
/// the first one's cause; none answering is `disconnected` with that cause. A device that has
/// not been heard from either way does not count yet.
#[derive(Debug, Clone, Default)]
pub struct PartsHealth {
    /// `None` when the part answered, `Some(reason)` when it did not.
    parts: std::collections::BTreeMap<String, Option<String>>,
}

impl PartsHealth {
    /// Records that `part` answered.
    pub fn connected(&mut self, part: &str) {
        self.set(part, None);
    }

    /// Records that `part` did not answer, and why.
    pub fn not_connected(&mut self, part: &str, reason: impl AsRef<str>) {
        self.set(part, Some(clip_reason(reason.as_ref())));
    }

    fn set(&mut self, part: &str, outcome: Option<String>) {
        if self.parts.len() >= MAX_HEALTH_PARTS && !self.parts.contains_key(part) {
            return;
        }
        self.parts.insert(part.to_string(), outcome);
    }

    /// The adapter's report for what is known so far, or `None` before any part was heard from.
    pub fn report(&self, adapter: &str) -> Option<HealthReport> {
        let total = self.parts.len();
        let failing: Vec<&String> = self.parts.values().flatten().collect();
        match (total, failing.first()) {
            (0, _) => None,
            (_, None) => Some(HealthReport::running(adapter)),
            (_, Some(reason)) if failing.len() == total => {
                Some(HealthReport::disconnected(adapter, reason.as_str()))
            }
            (_, Some(reason)) => Some(HealthReport::degraded(
                adapter,
                format!("{} of {total} devices not answering: {reason}", failing.len()),
            )),
        }
    }
}

/// Poll rounds without any answer after which [`QuietPolls`] says no device answers.
pub const QUIET_POLLS_LIMIT: u32 = 3;

/// For adapters that only hear from their devices when they answer (UDP lights and the like):
/// counts poll rounds with no answer at all, so silence can be told apart from a slow reply.
#[derive(Debug, Clone, Default)]
pub struct QuietPolls {
    quiet: u32,
}

impl QuietPolls {
    /// A device answered.
    pub fn heard(&mut self) {
        self.quiet = 0;
    }

    /// A poll round went out. Returns `true` once [`QUIET_POLLS_LIMIT`] rounds in a row went
    /// unanswered.
    pub fn polled(&mut self) -> bool {
        self.quiet = self.quiet.saturating_add(1);
        self.quiet > QUIET_POLLS_LIMIT
    }
}

/// Where an adapter owning `owned_prefix` publishes its health.
pub fn health_path(owned_prefix: &Path) -> Result<Path, CoreError> {
    Path::new(format!(
        "{}/{HEALTH_THING_LEAF}",
        owned_prefix.as_str().trim_end_matches('/')
    ))
}

/// Publishes `report` as the retained `adapter.health@1` Fact of the adapter behind `ctx`,
/// mounting its health Thing on first use (or finding it again after a restart).
///
/// The adapter needs an Emit grant for `adapter.health@1` under its `owned_prefix`.
pub fn publish_health(ctx: &AdapterContext, report: &HealthReport) -> Result<ThingId, CoreError> {
    let path = health_path(&ctx.manifest().owned_prefix)?;
    let schema = SchemaName::adapter_health();
    let thing_id = match ctx.register_thing(path.clone(), vec![schema.clone()], Vec::new()) {
        Ok(thing_id) => thing_id,
        Err(CoreError::PathAlreadyMounted(_)) => {
            let token =
                ctx.mint_stream_token(GrantTarget::PathGlob(PathGlob::any()), SchemaPattern::Any, 30)?;
            ctx.open_session(&token)?
                .resolve_path(&path)
                .ok_or_else(|| CoreError::PathNotFound(path.to_string()))?
        }
        Err(err) => return Err(err),
    };
    let payload =
        serde_json::to_value(report).map_err(|err| CoreError::Adapter(err.to_string()))?;
    ctx.emit(Event::fact(
        thing_id,
        path,
        schema,
        payload,
        ctx.principal().clone(),
        Origin::Adapter,
    ))?;
    Ok(thing_id)
}

/// [`publish_health`], logging instead of failing: health must never stop an adapter.
pub fn publish_health_quietly(ctx: &AdapterContext, report: &HealthReport) {
    if let Err(err) = publish_health(ctx, report) {
        tracing::debug!(error = %err, "could not publish connection health");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tracker_reports_changes_only() {
        let mut tracker = HealthTracker::new("shelly-kitchen");
        let first = tracker.failed("connection refused").expect("first outcome is reported");
        assert_eq!(first.status, HealthStatus::Disconnected);
        assert_eq!(first.reason.as_deref(), Some("connection refused"));
        assert_eq!(tracker.failed("connection refused"), None);
        assert!(tracker.failed("timed out").is_some(), "a new cause is reported");
        assert_eq!(tracker.succeeded().map(|r| r.status), Some(HealthStatus::Running));
        assert_eq!(tracker.succeeded(), None);
        assert!(tracker.failed("timed out").is_some());
    }

    #[test]
    fn the_payload_matches_the_schema_and_reasons_are_clipped() {
        let report = HealthReport::disconnected("mqtt", format!("refused\n{}", "x".repeat(400)))
            .with_retry_at_ms(42);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["adapter"], "mqtt");
        assert_eq!(json["status"], "disconnected");
        assert_eq!(json["retry_at_ms"], 42);
        let reason = json["reason"].as_str().unwrap();
        assert!(!reason.contains('\n') && reason.chars().count() == MAX_REASON_CHARS);
        let running = serde_json::to_value(HealthReport::running("mqtt")).unwrap();
        assert_eq!(running, serde_json::json!({"adapter": "mqtt", "status": "running"}));
        let back: HealthReport = serde_json::from_value(json).unwrap();
        assert_eq!(back, report);
    }

    #[test]
    fn several_devices_fold_into_one_report() {
        let mut parts = PartsHealth::default();
        assert_eq!(parts.report("cast"), None);
        parts.connected("den");
        assert_eq!(parts.report("cast").map(|r| r.status), Some(HealthStatus::Running));
        parts.not_connected("kitchen", "connection refused");
        let some = parts.report("cast").unwrap();
        assert_eq!(some.status, HealthStatus::Degraded);
        assert_eq!(
            some.reason.as_deref(),
            Some("1 of 2 devices not answering: connection refused")
        );
        parts.not_connected("den", "timed out");
        let none = parts.report("cast").unwrap();
        assert_eq!(none.status, HealthStatus::Disconnected);
        assert!(none.reason.is_some());
        parts.connected("den");
        parts.connected("kitchen");
        assert_eq!(parts.report("cast").map(|r| r.status), Some(HealthStatus::Running));
    }

    #[test]
    fn silence_is_noticed_after_a_few_unanswered_rounds() {
        let mut quiet = QuietPolls::default();
        for _ in 0..QUIET_POLLS_LIMIT {
            assert!(!quiet.polled());
        }
        assert!(quiet.polled());
        quiet.heard();
        assert!(!quiet.polled());
    }

    #[test]
    fn health_lives_just_under_the_owned_prefix() {
        let path = health_path(&Path::new("/shelly/kitchen").unwrap()).unwrap();
        assert_eq!(path.as_str(), "/shelly/kitchen/connection");
    }
}
