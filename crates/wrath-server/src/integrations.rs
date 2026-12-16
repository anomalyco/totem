//! Pure reading of the retained `integration.status@1` facts behind `GET /v1/integrations`
//! and `GET /v1/health`.
//!
//! The hub publishes one retained fact per configured integration under
//! `/system/integrations/<id>`; this module only reads them. A fact that does not parse is
//! skipped rather than guessed at.

use serde::Deserialize;
use serde_json::Value;
use wrath_protocol::{IntegrationCounts, IntegrationState, IntegrationStatus};

/// Schema of the per-integration status fact.
pub const INTEGRATION_STATUS_SCHEMA: &str = "integration.status@1";

/// Path prefix the status facts live under.
pub const INTEGRATIONS_PREFIX: &str = "/system/integrations";

/// Path glob covering every status fact.
pub const INTEGRATIONS_GLOB: &str = "/system/integrations/**";

/// Reads one status fact published at `path`.
///
/// `id` falls back to the last path segment and `name` to the id; `state` and `since_ms` are
/// required, because a status without them says nothing true.
pub fn integration_from_fact(path: &str, payload: &Value) -> Option<IntegrationStatus> {
    #[derive(serde::Deserialize)]
    struct Fact<'a> {
        #[serde(default, deserialize_with = "wrath_protocol::optional_field")]
        id: Option<&'a str>,
        #[serde(default, deserialize_with = "wrath_protocol::optional_field")]
        name: Option<&'a str>,
        state: IntegrationState,
        since_ms: i64,
        #[serde(default, deserialize_with = "wrath_protocol::optional_field")]
        message: Option<&'a str>,
        #[serde(default, deserialize_with = "wrath_protocol::optional_field")]
        retry_at_ms: Option<i64>,
    }
    let fact = Fact::deserialize(payload).ok()?;
    let nonempty = |text: &&str| !text.trim().is_empty();
    let id = fact.id.filter(nonempty).or_else(|| {
        path.strip_prefix(INTEGRATIONS_PREFIX)?.strip_prefix('/').filter(nonempty)
    })?;
    Some(IntegrationStatus {
        id: id.to_owned(),
        name: fact.name.filter(nonempty).unwrap_or(id).to_owned(),
        state: fact.state,
        message: fact.message.filter(nonempty).map(str::to_owned),
        since_ms: fact.since_ms,
        retry_at_ms: fact.retry_at_ms,
    })
}

/// Reads every status fact, keeping the latest per id, sorted by display name.
pub fn integrations_from_facts<'a, I>(facts: I) -> Vec<IntegrationStatus>
where
    I: IntoIterator<Item = (&'a str, &'a Value)>,
{
    let mut by_id: std::collections::BTreeMap<String, IntegrationStatus> =
        std::collections::BTreeMap::new();
    for (path, payload) in facts {
        if let Some(status) = integration_from_fact(path, payload) {
            by_id.insert(status.id.clone(), status);
        }
    }
    let mut list: Vec<IntegrationStatus> = by_id.into_values().collect();
    list.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    list
}

/// Running and failed counts; `retrying` counts as failed (it is not working right now).
pub fn integration_counts(integrations: &[IntegrationStatus]) -> IntegrationCounts {
    let mut counts = IntegrationCounts::default();
    for integration in integrations {
        match integration.state {
            IntegrationState::Running => counts.running += 1,
            IntegrationState::Failed | IntegrationState::Retrying => counts.failed += 1,
            IntegrationState::Starting | IntegrationState::Stopped | IntegrationState::Unknown => {}
        }
    }
    counts
}

/// `ok`, or `degraded` when any integration has failed or is retrying.
pub fn health_status(counts: IntegrationCounts) -> &'static str {
    if counts.failed > 0 {
        "degraded"
    } else {
        "ok"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_full_status_fact_reads_back_exactly() {
        let payload = json!({
            "id": "hue",
            "name": "Philips Hue",
            "state": "retrying",
            "message": "Could not reach the bridge at 192.0.2.10",
            "since_ms": 1_796_300_000_000_i64,
            "retry_at_ms": 1_796_300_030_000_i64
        });
        let status = integration_from_fact("/system/integrations/hue", &payload).unwrap();
        assert_eq!(status.id, "hue");
        assert_eq!(status.name, "Philips Hue");
        assert_eq!(status.state, IntegrationState::Retrying);
        assert_eq!(status.retry_at_ms, Some(1_796_300_030_000));
        assert_eq!(serde_json::to_value(&status).unwrap(), payload);
    }

    #[test]
    fn missing_id_and_name_fall_back_but_missing_state_is_skipped() {
        let minimal = json!({"state": "running", "since_ms": 5});
        let status = integration_from_fact("/system/integrations/zigbee", &minimal).unwrap();
        assert_eq!(
            (status.id.as_str(), status.name.as_str()),
            ("zigbee", "zigbee")
        );
        assert!(status.message.is_none());
        assert!(integration_from_fact("/system/integrations/x", &json!({"since_ms": 5})).is_none());
        assert!(
            integration_from_fact("/system/integrations/x", &json!({"state": "running"})).is_none()
        );
        assert!(integration_from_fact("/system/integrations/x", &json!("running")).is_none());
        let odd = integration_from_fact(
            "/system/integrations/x",
            &json!({"state": "hibernating", "since_ms": 1}),
        )
        .unwrap();
        assert_eq!(odd.state, IntegrationState::Unknown);
    }

    #[test]
    fn counts_and_health_follow_the_states() {
        let running = json!({"id": "a", "name": "Alpha", "state": "running", "since_ms": 1});
        let failed = json!({"id": "b", "name": "beta", "state": "failed", "since_ms": 1});
        let retrying = json!({"id": "c", "name": "Gamma", "state": "retrying", "since_ms": 1});
        let starting = json!({"id": "d", "name": "Delta", "state": "starting", "since_ms": 1});
        let list = integrations_from_facts([
            ("/system/integrations/a", &running),
            ("/system/integrations/b", &failed),
            ("/system/integrations/c", &retrying),
            ("/system/integrations/d", &starting),
        ]);
        let names: Vec<&str> = list.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["Alpha", "beta", "Delta", "Gamma"]);
        let counts = integration_counts(&list);
        assert_eq!((counts.running, counts.failed), (1, 2));
        assert_eq!(health_status(counts), "degraded");
        assert_eq!(health_status(integration_counts(&list[..1])), "ok");
        assert_eq!(health_status(IntegrationCounts::default()), "ok");
    }
}
