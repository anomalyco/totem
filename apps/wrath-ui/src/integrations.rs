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

/// Lifecycle of one integration, as reported by the hub: its five states.
///
/// While an integration runs, the hub folds what its devices report into these: every device
/// unreachable reads `retrying` with the reason in `message`; some unreachable reads `running`
/// with a `message` such as "1 of 2 devices is not answering".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationState {
    Starting,
    Running,
    Failed,
    Retrying,
    Stopped,
    #[serde(other)]
    Unknown,
}

/// How an integration is doing, as the app says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Starting,
    Working,
    /// Running, with some of its devices not answering.
    PartlyWorking,
    /// Failed, or none of its devices answer. The hub keeps trying on its own.
    NotWorking,
    TurnedOff,
    NoData,
}

impl Health {
    /// The state in words.
    pub fn label(self) -> &'static str {
        match self {
            Self::Starting => "Starting",
            Self::Working => "Connected",
            Self::PartlyWorking => "Partly working",
            Self::NotWorking => "Not working",
            Self::TurnedOff => "Turned off",
            Self::NoData => "No data",
        }
    }

    /// `true` when the integration needs the person's attention.
    pub fn is_problem(self) -> bool {
        matches!(self, Self::PartlyWorking | Self::NotWorking)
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
        // The hub's own sentence, as it says it: who does not answer and what to check, or
        // what a device answered as. Only a dump is dropped.
        status.message = status
            .message
            .and_then(|m| crate::hub_error::plain_server_message(&m));
        Some(status)
    }

    /// How it is doing, from its state and, while it runs, whether the hub said why not all
    /// of it works.
    pub fn health(&self) -> Health {
        match self.state {
            IntegrationState::Starting => Health::Starting,
            IntegrationState::Running if self.message.is_some() => Health::PartlyWorking,
            IntegrationState::Running => Health::Working,
            IntegrationState::Failed | IntegrationState::Retrying => Health::NotWorking,
            IntegrationState::Stopped => Health::TurnedOff,
            IntegrationState::Unknown => Health::NoData,
        }
    }

    /// `true` when a device whose owner is `owner` comes from this one: `/adapters/hue`, or
    /// `/adapters/shelly-kitchen` for an integration that runs one adapter per device.
    pub fn owns(&self, owner: &str) -> bool {
        owner.strip_prefix("/adapters/").is_some_and(|rest| {
            rest == self.id
                || rest
                    .strip_prefix(self.id.as_str())
                    .is_some_and(|tail| tail.starts_with(['/', '-']))
        })
    }

    /// The one line under the name: the hub's reason when not all of it works, and when it
    /// tries again. Nothing while it works.
    pub fn detail(&self, now_ms: u64) -> Option<String> {
        let health = self.health();
        let retry = match (self.retry_at_ms, self.state) {
            (Some(at), _) if health == Health::NotWorking => Some(retry_phrase(at, now_ms)),
            (None, IntegrationState::Retrying) => Some(KEEPS_TRYING.to_owned()),
            _ => None,
        };
        match (&self.message, retry) {
            (Some(message), Some(retry)) => Some(format!("{message} {retry}")),
            (Some(message), None) if health != Health::Working => Some(message.clone()),
            (None, Some(retry)) => Some(retry),
            _ => None,
        }
    }
}

/// Said when the hub retries on its own but gave no time.
pub const KEEPS_TRYING: &str = "It keeps trying on its own.";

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
        b.health()
            .is_problem()
            .cmp(&a.health().is_problem())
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
        .filter(|s| s.health().is_problem() && owners.iter().any(|o| s.owns(o)))
        .collect();
    match hit.as_slice() {
        [] => None,
        // Short enough for a phone's width: the first half of the hub's sentence ("Kitchen is
        // not answering", "1 of 2 devices is not answering"); the integration's row says the rest.
        [one] if one.health() == Health::PartlyWorking => Some(match (first_half(one), not_answering(one)) {
            (Some(half), _) => format!("{}: {half}.", one.name),
            (None, Some(count)) => format!("{}: {count} not answering.", one.name),
            (None, None) => format!("Some {} devices are not answering. They may not update.", one.name),
        }),
        [one] => Some(format!("{} is not working. Its devices may not update.", one.name)),
        many => Some(format!(
            "{} integrations are not working. Some devices may not update.",
            many.len()
        )),
    }
}

/// What comes before the colon of the hub's sentence ("Kitchen is not answering: check that
/// ..."), or `None` when it has no colon.
fn first_half(status: &IntegrationStatus) -> Option<&str> {
    let (half, rest) = status.message.as_deref()?.split_once(": ")?;
    (!half.trim().is_empty() && !rest.trim().is_empty()).then_some(half.trim())
}

/// "1 of 2 devices is" from the hub's "1 of 2 devices is not answering..."; `None` when the
/// message gives no count.
fn not_answering(status: &IntegrationStatus) -> Option<String> {
    let (count, _) = status.message.as_deref()?.split_once(" not answering")?;
    let words: Vec<&str> = count.split_whitespace().collect();
    match words.as_slice() {
        [n, "of", m, "device" | "devices", "is" | "are"] if n.parse::<u32>().is_ok() && m.parse::<u32>().is_ok() => {
            Some(count.to_owned())
        }
        _ => None,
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
        assert_eq!(list[2].health().label(), "No data");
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
    fn the_hubs_device_health_reads_in_words() {
        let read = |payload: Value| IntegrationStatus::from_fact("/system/integrations/shelly", &payload).unwrap();
        // Every device unreachable: the hub reports retrying with the reason (as it does for Shelly).
        let down = read(json!({ "id": "shelly", "name": "Shelly", "state": "retrying",
            "message": "Could not connect: the device did not answer in time" }));
        assert_eq!(down.health().label(), "Not working");
        assert!(down.health().is_problem());
        assert_eq!(
            down.detail(0).as_deref(),
            Some("Could not connect: the device did not answer in time. It keeps trying on its own.")
        );
        let timed = read(json!({ "state": "retrying", "retry_at_ms": 30_000 }));
        assert_eq!(timed.detail(0).as_deref(), Some("Trying again in 30 seconds."));
        // Some devices unreachable: running, with a message.
        let partly = read(json!({ "name": "Shelly", "state": "running",
            "message": "1 of 2 devices is not answering: Could not connect" }));
        assert_eq!(partly.health(), Health::PartlyWorking);
        assert_eq!(partly.health().label(), "Partly working");
        assert_eq!(partly.detail(0).as_deref(), Some("1 of 2 devices is not answering: Could not connect."));
        // The hub's own words (integrations-health-dark), as it says them.
        let hub = read(json!({ "name": "Shelly", "state": "running",
            "message": "1 of 2 devices is not answering: could not connect: the device did not answer in time" }));
        assert_eq!(
            hub.detail(0).as_deref(),
            Some("1 of 2 devices is not answering: could not connect: the device did not answer in time.")
        );
        let fine = read(json!({ "state": "running", "retry_at_ms": 30_000 }));
        assert_eq!(fine.detail(0), None, "working says nothing more");
        for (state, word) in [("starting", "Starting"), ("running", "Connected"), ("failed", "Not working"),
            ("retrying", "Not working"), ("stopped", "Turned off"), ("degraded", "No data")] {
            assert_eq!(read(json!({ "state": state })).health().label(), word);
        }
    }

    #[test]
    fn the_hubs_reason_is_shown_in_its_own_words_however_long() {
        let read = |payload: Value| IntegrationStatus::from_fact("/system/integrations/shelly", &payload).unwrap();
        // The hub names the devices that do not answer and what to check, in one sentence
        // longer than a banner's.
        let said = "Kitchen and Porch light are not answering: check that they are switched on and \
            connected to the network, and that their addresses in the integration's settings are right";
        let down = read(json!({ "name": "Shelly", "state": "retrying", "message": said }));
        assert_eq!(down.detail(0), Some(format!("{said}. {KEEPS_TRYING}")));
        // A device that answered as another kind, while the rest works.
        let other = "Café Strip answered as a bulb, not a plug or switch: change its type to Bulb in the integration's settings";
        let partly = IntegrationStatus::from_fact(
            "/system/integrations/tplink",
            &json!({ "name": "TP-Link", "state": "running", "message": other }),
        )
        .unwrap();
        assert_eq!(partly.health(), Health::PartlyWorking);
        assert_eq!(partly.detail(0), Some(format!("{other}.")));
        // Home says the first half: who, and what is wrong.
        assert_eq!(
            home_notice(&[partly], ["/adapters/tplink-cafe-strip"]).as_deref(),
            Some("TP-Link: Café Strip answered as a bulb, not a plug or switch.")
        );
        let one = read(json!({ "name": "Shelly", "state": "running",
            "message": "Kitchen is not answering: check that it is switched on and connected to the network, and that its address in the integration's settings is right" }));
        assert_eq!(
            home_notice(&[one], ["/adapters/shelly-kitchen"]).as_deref(),
            Some("Shelly: Kitchen is not answering.")
        );
        // Still waiting for its first answer: the hub's count.
        let waiting = read(json!({ "name": "Shelly", "state": "running", "message": "1 of 2 devices has not answered yet" }));
        assert_eq!(waiting.detail(0).as_deref(), Some("1 of 2 devices has not answered yet."));
    }

    #[test]
    fn home_says_so_only_for_an_integration_behind_its_devices() {
        let status = |id: &str, name: &str, state: &str| {
            IntegrationStatus::from_fact(&format!("{INTEGRATION_PATH_PREFIX}{id}"), &json!({ "name": name, "state": state })).unwrap()
        };
        let partly = IntegrationStatus::from_fact(
            "/system/integrations/shelly",
            &json!({ "name": "Shelly", "state": "running", "message": "1 of 2 devices is not answering" }),
        )
        .unwrap();
        assert_eq!(
            home_notice(&[partly], ["/adapters/shelly-porch-light"]).as_deref(),
            Some("Shelly: 1 of 2 devices is not answering."),
            "one adapter per device is named <integration>-<device>"
        );
        // Two cameras, one not answering: never "Cameras's devices".
        let cameras = IntegrationStatus::from_fact(
            "/system/integrations/camera",
            &json!({ "name": "Cameras", "state": "running",
                     "message": "2 of 3 devices are not answering: the device could not be reached" }),
        )
        .unwrap();
        assert_eq!(
            home_notice(&[cameras], ["/adapters/camera-garden"]).as_deref(),
            Some("Cameras: 2 of 3 devices are not answering.")
        );
        let vague = IntegrationStatus::from_fact(
            "/system/integrations/camera",
            &json!({ "name": "Cameras", "state": "running", "message": "Some cameras are slow" }),
        )
        .unwrap();
        assert_eq!(
            home_notice(&[vague], ["/adapters/camera-garden"]).as_deref(),
            Some("Some Cameras devices are not answering. They may not update.")
        );
        let list = [status("hue", "Philips Hue", "failed"), status("zigbee", "Zigbee", "retrying"), status("sun", "Sun", "stopped")];
        assert_eq!(home_notice(&list, ["/adapters/weather"]), None, "no device of a broken one on Home");
        assert_eq!(
            home_notice(&list, ["/adapters/hue", "/adapters/weather"]).as_deref(),
            Some("Philips Hue is not working. Its devices may not update.")
        );
        assert_eq!(
            home_notice(&list, ["/adapters/zigbee/bridge"]).as_deref(),
            Some("Zigbee is not working. Its devices may not update.")
        );
        assert_eq!(
            home_notice(&list, ["/adapters/hue", "/adapters/zigbee"]).as_deref(),
            Some("2 integrations are not working. Some devices may not update.")
        );
        assert_eq!(home_notice(&list, ["/adapters/sun"]), None, "turned off is the person's choice");
        assert!(list[0].owns("/adapters/hue-upstairs"));
        assert!(!list[0].owns("/adapters/huecloud"));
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
            json!({ "name": "Wrath", "version": "0.1.0", "hub_id": "home", "api": "v1" }),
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
