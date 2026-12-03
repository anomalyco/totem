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
    fn health_lives_just_under_the_owned_prefix() {
        let path = health_path(&Path::new("/shelly/kitchen").unwrap()).unwrap();
        assert_eq!(path.as_str(), "/shelly/kitchen/connection");
    }
}
