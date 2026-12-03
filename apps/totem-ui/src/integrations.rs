//! Integration health as the hub reports it, and the hub's own identity.
//!
//! The hub keeps one retained fact per configured integration at `/system/integrations/<id>`
//! with schema `integration.status@1`. These helpers read those payloads and put their state
//! into words; nothing here invents a status the hub did not send.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

/// Path prefix of the retained integration status facts.
pub const INTEGRATION_PATH_PREFIX: &str = "/system/integrations/";
/// Schema of one integration status fact.
pub const INTEGRATION_STATUS_SCHEMA: &str = "integration.status@1";

/// Lifecycle of one integration, as reported by the hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationState {
    Starting,
    Running,
    Failed,
    Retrying,
    Stopped,
    /// Running, but not doing all of its job (some devices unreachable, say).
    Degraded,
    /// Lost its connection to the bridge or service and is trying to get it back.
    Disconnected,
    #[serde(other)]
    Unknown,
}

impl IntegrationState {
    /// The state in words.
    pub fn label(self) -> &'static str {
        match self {
            Self::Starting => "Starting",
            Self::Running => "Working",
            Self::Failed | Self::Degraded => "Not working",
            Self::Retrying | Self::Disconnected => "Reconnecting",
            Self::Stopped => "Turned off",
            Self::Unknown => "No data",
        }
    }

    /// `true` when the integration needs the person's attention.
    pub fn is_problem(self) -> bool {
        matches!(self, Self::Failed | Self::Retrying | Self::Degraded | Self::Disconnected)
    }

    /// `true` while the hub is trying to get the connection back by itself.
    pub fn is_reconnecting(self) -> bool {
        matches!(self, Self::Retrying | Self::Disconnected)
    }

    /// A reason code the hub may send beside a `running` state.
    fn from_reason(reason: &str) -> Option<Self> {
        match reason {
            "degraded" => Some(Self::Degraded),
            "disconnected" => Some(Self::Disconnected),
            _ => None,
        }
    }
}

/// One `integration.status@1` payload.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IntegrationStatus {
    pub id: String,
    pub name: String,
    pub state: IntegrationState,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub since_ms: Option<u64>,
    #[serde(default)]
    pub retry_at_ms: Option<u64>,
    /// Why a running integration is not fully working (`degraded`, `disconnected`), when the
    /// hub says so beside the state rather than in it.
    #[serde(default)]
    pub reason: Option<String>,
}

impl IntegrationStatus {
    /// Parses one fact payload; a payload without an id falls back to the path's last segment.
    pub fn from_fact(path: &str, payload: &Value) -> Option<Self> {
        let mut payload = payload.clone();
        let id_from_path = path.strip_prefix(INTEGRATION_PATH_PREFIX)?;
        if id_from_path.is_empty() || id_from_path.contains('/') {
            return None;
        }
        let obj = payload.as_object_mut()?;
        obj.entry("id").or_insert_with(|| Value::from(id_from_path));
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or(id_from_path)
            .to_owned();
        obj.entry("name").or_insert_with(|| Value::from(id));
        let mut status: Self = serde_json::from_value(payload).ok()?;
        status.message = status
            .message
            .and_then(|m| crate::hub_error::plain_server_message(&m));
        if status.state == IntegrationState::Running
            && let Some(state) = status.reason.as_deref().and_then(IntegrationState::from_reason)
        {
            status.state = state;
        }
        Some(status)
    }

    /// `true` when a device whose owner is `owner` (`/adapters/hue`) comes from this one.
    pub fn owns(&self, owner: &str) -> bool {
        owner
            .strip_prefix("/adapters/")
            .is_some_and(|rest| rest == self.id || rest.starts_with(&format!("{}/", self.id)))
    }

    /// The one line under the name: the problem when there is one, else nothing.
    pub fn detail(&self, now_ms: u64) -> Option<String> {
        let retry = self.retry_at_ms.map(|at| retry_phrase(at, now_ms));
        match (&self.message, retry) {
            (Some(message), Some(retry)) if self.state.is_problem() => {
                Some(format!("{message} {retry}"))
            }
            (Some(message), _) if self.state != IntegrationState::Running => Some(message.clone()),
            (None, Some(retry)) if self.state.is_problem() => Some(retry),
            _ => None,
        }
    }
}

/// "Trying again in 45 seconds." relative to `now_ms`.
pub fn retry_phrase(retry_at_ms: u64, now_ms: u64) -> String {
    let secs = retry_at_ms.saturating_sub(now_ms).div_ceil(1000);
    match secs {
        0 => "Trying again now.".to_owned(),
        1 => "Trying again in 1 second.".to_owned(),
        2..=89 => format!("Trying again in {secs} seconds."),
        _ => {
            let mins = secs.div_ceil(60);
            format!("Trying again in {mins} minutes.")
        }
    }
}

/// Every integration status found in `values`, problems first, then by name.
pub fn collect(values: &BTreeMap<(String, String), Value>) -> Vec<IntegrationStatus> {
    let mut list: Vec<IntegrationStatus> = values
        .iter()
        .filter(|((path, schema), _)| {
            schema == INTEGRATION_STATUS_SCHEMA && path.starts_with(INTEGRATION_PATH_PREFIX)
        })
        .filter_map(|((path, _), payload)| IntegrationStatus::from_fact(path, payload))
        .collect();
    list.sort_by(|a, b| {
        b.state
            .is_problem()
            .cmp(&a.state.is_problem())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    list
}

/// The one quiet line Home shows when an integration behind its devices is not working.
///
/// `owners` lists the owner of every device Home shows; an integration with no device there
/// (or one that is working, starting or turned off) says nothing.
pub fn home_notice<'a>(statuses: &[IntegrationStatus], owners: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let owners: Vec<&str> = owners.into_iter().collect();
    let hit: Vec<&IntegrationStatus> = statuses
        .iter()
        .filter(|s| s.state.is_problem() && owners.iter().any(|o| s.owns(o)))
        .collect();
    match hit.as_slice() {
        [] => None,
        [one] if one.state.is_reconnecting() => Some(format!(
            "{} is reconnecting. Its devices may not update until it is back.",
            one.name
        )),
        [one] => Some(format!("{} is not working. Its devices may not update.", one.name)),
        many => Some(format!(
            "{} integrations are not working. Some devices may not update.",
            many.len()
        )),
    }
}

/// `GET /v1/hub`: the hub's name and version, readable without signing in.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HubInfo {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub hub_id: Option<String>,
}

/// One entry of `GET /v1/approvals`: a change waiting for the person's yes or no.
///
/// The hub keeps this list, so approvals survive the app reconnecting or restarting.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HubApproval {
    pub id: String,
    pub device_path: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub requested_by: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub created_ms: Option<i64>,
    #[serde(default)]
    pub expires_ms: Option<i64>,
    /// Technical details, needed to answer the approval.
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub principal: String,
    #[serde(default)]
    pub correlation_id: String,
    #[serde(default)]
    pub payload_hash: String,
    #[serde(default)]
    pub expires_at: String,
    /// The change in words ("Unlock", "Set brightness to 40%"), when the hub received the
    /// request itself.
    #[serde(default)]
    pub change: Option<String>,
    /// The exact request waiting for approval, checked by the hub against `payload_hash`.
    /// Present only beside `change`; without it the app can only deny.
    #[serde(default)]
    pub payload: Option<Value>,
}

/// Pulls the approvals out of `GET /v1/approvals`; entries the app could not answer are dropped.
pub fn approvals_from(value: &Value) -> Vec<HubApproval> {
    value
        .get("approvals")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|item| serde_json::from_value::<HubApproval>(item.clone()).ok())
                .filter(|a| !a.id.is_empty() && !a.correlation_id.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key(id: &str) -> (String, String) {
        (
            format!("{INTEGRATION_PATH_PREFIX}{id}"),
            INTEGRATION_STATUS_SCHEMA.to_owned(),
        )
    }

    #[test]
    fn statuses_are_read_from_retained_facts_problems_first() {
        let mut values = BTreeMap::new();
        values.insert(
            key("hue"),
            json!({
                "id": "hue", "name": "Philips Hue", "state": "failed",
                "message": "Could not reach the bridge at 192.0.2.10",
                "since_ms": 1_000, "retry_at_ms": 31_000
            }),
        );
        values.insert(
            key("caseta"),
            json!({ "name": "Lutron Caséta", "state": "running" }),
        );
        values.insert(key("odd"), json!({ "state": "warming_up" }));
        values.insert(
            (
                "/home/kitchen/x".to_owned(),
                INTEGRATION_STATUS_SCHEMA.to_owned(),
            ),
            json!({}),
        );
        values.insert(
            (
                "/system/integrations/a/b".to_owned(),
                INTEGRATION_STATUS_SCHEMA.to_owned(),
            ),
            json!({ "state": "running" }),
        );

        let list = collect(&values);
        let names: Vec<&str> = list.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Philips Hue", "Lutron Caséta", "odd"]);
        assert_eq!(list[1].id, "caseta", "a missing id falls back to the path");
        assert_eq!(list[2].state, IntegrationState::Unknown);
        assert_eq!(list[2].state.label(), "No data");
        assert_eq!(
            list[0].detail(1_000).as_deref(),
            Some("Could not reach the bridge at 192.0.2.10. Trying again in 30 seconds.")
        );
        assert_eq!(
            list[1].detail(1_000),
            None,
            "a working integration has nothing to add"
        );
    }

    #[test]
    fn degraded_and_disconnected_read_as_problems_in_words() {
        let read = |payload: Value| IntegrationStatus::from_fact("/system/integrations/hue", &payload).unwrap();
        let degraded = read(json!({ "name": "Philips Hue", "state": "degraded", "message": "2 lights are not answering." }));
        assert_eq!(degraded.state.label(), "Not working");
        assert!(degraded.state.is_problem());
        assert_eq!(degraded.detail(0).as_deref(), Some("2 lights are not answering."));
        let lost = read(json!({ "name": "Philips Hue", "state": "disconnected", "retry_at_ms": 30_000 }));
        assert_eq!(lost.state.label(), "Reconnecting");
        assert_eq!(lost.detail(0).as_deref(), Some("Trying again in 30 seconds."));
        let by_reason = read(json!({ "name": "Philips Hue", "state": "running", "reason": "disconnected" }));
        assert_eq!(by_reason.state, IntegrationState::Disconnected);
        let fine = read(json!({ "name": "Philips Hue", "state": "running", "reason": "something_new" }));
        assert_eq!(fine.state.label(), "Working");
        for (state, word) in [("starting", "Starting"), ("running", "Working"), ("failed", "Not working"),
            ("retrying", "Reconnecting"), ("stopped", "Turned off")] {
            assert_eq!(read(json!({ "state": state })).state.label(), word);
        }
    }

    #[test]
    fn home_says_so_only_for_an_integration_behind_its_devices() {
        let status = |id: &str, name: &str, state: &str| {
            IntegrationStatus::from_fact(&format!("{INTEGRATION_PATH_PREFIX}{id}"), &json!({ "name": name, "state": state })).unwrap()
        };
        let list = [status("hue", "Philips Hue", "failed"), status("zigbee", "Zigbee", "retrying"), status("sun", "Sun", "stopped")];
        assert_eq!(home_notice(&list, ["/adapters/weather"]), None, "no device of a broken one on Home");
        assert_eq!(
            home_notice(&list, ["/adapters/hue", "/adapters/weather"]).as_deref(),
            Some("Philips Hue is not working. Its devices may not update.")
        );
        assert_eq!(
            home_notice(&list, ["/adapters/zigbee/bridge"]).as_deref(),
            Some("Zigbee is reconnecting. Its devices may not update until it is back.")
        );
        assert_eq!(
            home_notice(&list, ["/adapters/hue", "/adapters/zigbee"]).as_deref(),
            Some("2 integrations are not working. Some devices may not update.")
        );
        assert_eq!(home_notice(&list, ["/adapters/sun"]), None, "turned off is the person's choice");
        assert!(!list[0].owns("/adapters/hue-extra"));
    }

    #[test]
    fn retry_times_read_as_words() {
        assert_eq!(retry_phrase(10_000, 10_000), "Trying again now.");
        assert_eq!(retry_phrase(5_000, 10_000), "Trying again now.");
        assert_eq!(retry_phrase(10_400, 10_000), "Trying again in 1 second.");
        assert_eq!(retry_phrase(55_000, 10_000), "Trying again in 45 seconds.");
        assert_eq!(retry_phrase(310_000, 10_000), "Trying again in 5 minutes.");
    }

    #[test]
    fn a_raw_message_is_dropped_rather_than_shown() {
        let status = IntegrationStatus::from_fact(
            "/system/integrations/hue",
            &json!({ "state": "failed", "message": "{\"errno\": 61}" }),
        )
        .expect("status");
        assert_eq!(status.message, None);
        assert_eq!(status.name, "hue");
    }

    #[test]
    fn hub_info_tolerates_missing_fields() {
        let info: HubInfo = serde_json::from_value(
            json!({ "name": "Totem", "version": "0.1.0", "hub_id": "home", "api": "v1" }),
        )
        .unwrap();
        assert_eq!(info.version.as_deref(), Some("0.1.0"));
        let bare: HubInfo = serde_json::from_value(json!({})).unwrap();
        assert_eq!(bare.version, None);
    }

    #[test]
    fn approvals_are_read_from_the_hub_list() {
        let body = json!({ "approvals": [{
            "id": "0196a1c2-0000-7000-8000-0000000000a1",
            "device_path": "/home/entry/front-lock",
            "device_name": "Front Lock",
            "action": "Change lock",
            "requested_by": "Assistant",
            "reason": "Your access rules ask for approval before this change.",
            "created_ms": 1796300000000_i64,
            "expires_ms": 1796300300000_i64,
            "schema": "lock@1",
            "principal": "/principals/home-agent",
            "correlation_id": "0196a1c2-0000-7000-8000-0000000000c1",
            "payload_hash": "abc123",
            "expires_at": "2026-12-03T10:05:00Z"
        }, { "id": "broken" }] });
        let list = approvals_from(&body);
        assert_eq!(list.len(), 1, "an entry without what it takes to answer is dropped");
        assert_eq!(list[0].device_name, "Front Lock");
        assert_eq!(list[0].correlation_id, "0196a1c2-0000-7000-8000-0000000000c1");
        assert!(approvals_from(&json!({})).is_empty());
    }
}
