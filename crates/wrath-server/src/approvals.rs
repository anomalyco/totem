//! Pure bookkeeping behind `GET /v1/approvals`.
//!
//! The bus announces a suspended request once, as the live-only `grant.ask@1` fact, and
//! keeps the authoritative pending table to itself (looked up only by id). So the server
//! keeps an [`ApprovalIndex`] of the asks it has seen, and every listing re-checks each id
//! against the bus before showing it: the index only says *which* ids to ask about, never
//! whether one is still waiting. A client that reconnects, restarts or was offline when the
//! ask was announced still finds it here.
//!
//! No I/O and no clock: the caller passes `now`.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::Value;
use wrath_core::compute_request_payload_hash;
use wrath_protocol::{
    BusAction, CorrelationId, Grant, GrantAskPayload, GrantEffect, PendingApproval, PrincipalId,
};
use uuid::Uuid;

use crate::devices::human_name_from_segment;

/// Most asks remembered at once. The bus caps pending asks per principal, so this is only a
/// backstop against an index that is never pruned.
pub const MAX_TRACKED_APPROVALS: usize = 1_024;

/// Where the routines engine says which routine or scene a held change belongs to.
pub const ROUTINES_GLOB: &str = "/adapters/flow";

/// The routines engine's `routine.asks@1` fact: which routine or scene a held change is for.
pub fn routine_asks_schema() -> wrath_protocol::SchemaName {
    wrath_protocol::SchemaName::parse("routine.asks@1").expect("static schema valid")
}

/// Which routine or scene asked for a held change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskedBy {
    Routine(String),
    Scene(String),
}

/// Reads a `routine.asks@1` fact: the held change's correlation id and what asked for it.
/// Only the routines engine itself may say so; anything else is ignored.
pub fn asked_by(event: &wrath_protocol::Event) -> Option<(CorrelationId, AskedBy)> {
    if event.emitter.as_str() != ROUTINES_GLOB || event.schema != routine_asks_schema() {
        return None;
    }
    let correlation_id: CorrelationId =
        serde_json::from_value(event.payload.get("correlation_id")?.clone()).ok()?;
    let text = |key: &str| {
        event
            .payload
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
    };
    let by = match (text("routine_name"), text("scene_name")) {
        (Some(routine), _) => AskedBy::Routine(routine),
        (None, Some(scene)) => AskedBy::Scene(scene),
        (None, None) => return None,
    };
    Some((correlation_id, by))
}

/// One remembered ask and when it was announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedAsk {
    pub ask: GrantAskPayload,
    pub announced_at: DateTime<Utc>,
    /// The routine or scene that asked, when one did.
    pub asked_by: Option<AskedBy>,
}

/// Asks the server has seen announced, oldest first, bounded by [`MAX_TRACKED_APPROVALS`].
#[derive(Debug, Default, Clone)]
pub struct ApprovalIndex {
    entries: VecDeque<TrackedAsk>,
    pub(crate) in_flight: InFlightRequests,
    /// What asked for changes not announced yet, by correlation id, oldest first.
    asked: VecDeque<(CorrelationId, AskedBy)>,
}

impl ApprovalIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remembers that the change `correlation_id` was asked for by a routine or a scene.
    pub fn asked_by(&mut self, correlation_id: CorrelationId, by: AskedBy) {
        // The two observer queues can wake the actor in either order.
        if let Some(entry) = self.entries.iter_mut().find(|e| e.ask.correlation_id == correlation_id) {
            entry.asked_by = Some(by);
            return;
        }
        self.asked.push_back((correlation_id, by));
        while self.asked.len() > MAX_TRACKED_APPROVALS {
            self.asked.pop_front();
        }
    }

    /// Remembers an announced ask, evicting the oldest when full.
    pub fn record(&mut self, ask: GrantAskPayload, announced_at: DateTime<Utc>) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.ask.approval_id == ask.approval_id) {
            entry.ask = ask;
            entry.announced_at = announced_at;
            return;
        }
        let asked_by = self
            .asked
            .iter()
            .position(|(correlation_id, _)| *correlation_id == ask.correlation_id)
            .and_then(|at| self.asked.remove(at))
            .map(|(_, by)| by);
        self.entries.push_back(TrackedAsk { ask, announced_at, asked_by });
        if self.entries.len() > MAX_TRACKED_APPROVALS {
            self.entries.pop_front();
        }
    }

    /// Forgets an ask (answered, expired or no longer known to the bus).
    pub fn forget(&mut self, id: Uuid) {
        self.entries.retain(|entry| entry.ask.approval_id != id);
    }

    /// Forgets every ask whose deadline has passed.
    pub fn prune_expired(&mut self, now: DateTime<Utc>) {
        self.entries.retain(|entry| entry.ask.expires_at > now);
    }

    pub(crate) fn for_request(&self, id: wrath_core::EventId) -> Option<TrackedAsk> {
        self.entries.iter().rev().find(|entry| entry.ask.request_event_id == id).cloned()
    }

    /// Remembered asks, oldest first.
    pub fn tracked(&self) -> Vec<TrackedAsk> {
        self.entries.iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Whether `principal`, holding `grants`, may see this ask: it asked for the change itself,
/// or it holds a live `Approve` grant covering the target.
pub fn visible_to(
    ask: &GrantAskPayload,
    principal: &PrincipalId,
    grants: &[Grant],
    now: DateTime<Utc>,
) -> bool {
    if &ask.principal == principal {
        return true;
    }
    let covered = |grant: &&Grant| {
        grant.action == BusAction::Approve
            && grant.target.matches(ask.thing_id, &ask.path)
            && grant.schema.matches(&ask.schema)
            && !grant.is_expired(now)
    };
    let denied = grants
        .iter()
        .filter(covered)
        .any(|grant| grant.effect == GrantEffect::Deny);
    !denied
        && grants
            .iter()
            .filter(covered)
            .any(|grant| grant.effect != GrantEffect::Deny)
}

/// What the change does, in words: `lock.request@1` -> `Change lock`.
pub fn action_text(schema: &str) -> String {
    let family = schema.split_once('@').map_or(schema, |(family, _)| family);
    let base = [".request", ".command", ".set"]
        .iter()
        .find_map(|suffix| family.strip_suffix(suffix))
        .unwrap_or(family);
    let words = base.replace(['_', '.', '-'], " ");
    let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
    if words.is_empty() {
        "Change device".to_owned()
    } else {
        format!("Change {}", words.to_ascii_lowercase())
    }
}

/// Who asked, in words: the hub owner, a routine, or the title-cased last segment of the
/// principal.
pub fn requester_text(principal: &PrincipalId) -> String {
    if principal.is_root() {
        return "Hub owner".to_owned();
    }
    if principal.as_str() == ROUTINES_GLOB {
        return "A routine".to_owned();
    }
    let raw = principal.as_str();
    let leaf = raw.rsplit('/').next().unwrap_or(raw);
    let name = human_name_from_segment(leaf);
    if name.is_empty() {
        "Someone".to_owned()
    } else {
        name
    }
}

/// Why approval is needed, as a plain sentence. The bus's own wording stays in logs.
pub fn reason_text(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("newly mounted") || lower.contains("follow_new") {
        "This device was added recently, so changes to it need your approval first.".to_owned()
    } else {
        "Your access rules ask for approval before this change.".to_owned()
    }
}

/// Most requests remembered while they are in flight. Each entry lives only as long as its
/// `POST /v1/requests` call, so this is a backstop, not a working limit.
pub const MAX_IN_FLIGHT_REQUESTS: usize = 4_096;

/// Requests the hub received over HTTP and is still waiting on, keyed by correlation id.
///
/// The bus announces an approval without the request's payload. Remembering what each
/// in-flight request asked for lets `GET /v1/approvals` say exactly what would change, so a
/// person (or an app that reconnected) can allow it, not only deny it.
#[derive(Debug, Default, Clone)]
pub struct InFlightRequests {
    entries: BTreeMap<CorrelationId, Arc<Value>>,
}

impl InFlightRequests {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remembers a request's payload. Returns `false` (and remembers nothing) when full.
    pub fn insert(&mut self, correlation_id: CorrelationId, payload: Value) -> bool {
        if self.entries.len() >= MAX_IN_FLIGHT_REQUESTS
            && !self.entries.contains_key(&correlation_id)
        {
            return false;
        }
        self.entries.insert(correlation_id, Arc::new(payload));
        true
    }

    pub fn remove(&mut self, correlation_id: &CorrelationId) {
        self.entries.remove(correlation_id);
    }

    /// The payload the request with this correlation id carried, when it is still in flight.
    pub fn payload(&self, correlation_id: &CorrelationId) -> Option<&Value> {
        self.entries.get(correlation_id).map(Arc::as_ref)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Whether `payload` is exactly what `ask` holds (it hashes to its `payload_hash`).
pub fn matches_hash(ask: &GrantAskPayload, payload: &Value) -> bool {
    compute_request_payload_hash(ask.thing_id, &ask.schema, payload) == ask.payload_hash
}

/// The remembered payload for `ask`, only when it hashes to exactly what the bus is holding.
///
/// The hash binds the approval to the request; a payload that does not match is never shown,
/// so a person can never be asked to allow something other than what would run.
pub fn verified_payload<'a>(
    ask: &GrantAskPayload,
    in_flight: &'a InFlightRequests,
) -> Option<&'a Value> {
    let payload = in_flight.payload(&ask.correlation_id)?;
    matches_hash(ask, payload).then_some(payload)
}

fn number(value: &Value) -> Option<f64> {
    value.as_f64()
}

fn whole(value: f64) -> String {
    let rounded = (value * 10.0).round() / 10.0;
    if (rounded - rounded.round()).abs() < f64::EPSILON {
        format!("{}", rounded.round() as i64)
    } else {
        format!("{rounded:.1}")
    }
}

/// A `0..=1` fraction or a `0..=100` percentage, as a percentage.
fn percent(value: f64, fraction: bool) -> String {
    let pct = if fraction { value * 100.0 } else { value };
    format!("{}%", whole(pct.clamp(0.0, 100.0)))
}

fn sentence(raw: &str) -> String {
    let words = raw.replace(['_', '-'], " ");
    let mut chars = words.trim().chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn arm_text(word: &str) -> String {
    match word {
        "disarm" | "disarmed" | "off" => "Disarm".to_owned(),
        "armed_home" | "stay_armed" | "home" | "stay" => "Arm home".to_owned(),
        "armed_away" | "away_armed" | "away" => "Arm away".to_owned(),
        "armed_night" | "night_armed" | "night" => "Arm night".to_owned(),
        other => sentence(other),
    }
}

/// The requested change in words: `lock.request@1 {"locked": false}` -> `Unlock`.
///
/// Pure and total: an unfamiliar payload falls back to `Set <field> to <value>` pairs, never
/// to raw JSON.
pub fn change_text(schema: &str, payload: &Value) -> String {
    let family = schema.split_once('@').map_or(schema, |(family, _)| family);
    let base = [".request", ".command", ".set", ".control"]
        .iter()
        .find_map(|suffix| family.strip_suffix(suffix))
        .unwrap_or(family);
    let direct = !family.contains('.');
    let field = |key: &str| payload.get(key);
    let mut parts: Vec<String> = Vec::new();

    match base {
        "lock" => {
            let locked = field("locked").and_then(Value::as_bool).or_else(|| {
                field("target_state")
                    .and_then(Value::as_i64)
                    .map(|state| state == 1)
            });
            match locked {
                Some(true) => parts.push("Lock".to_owned()),
                Some(false) => parts.push("Unlock".to_owned()),
                None => {}
            }
        }
        "security_system" | "alarm" => {
            if let Some(target) = field("target_state").and_then(Value::as_str) {
                parts.push(arm_text(target));
            } else if let Some(action) = field("action").and_then(Value::as_str) {
                if action == "arm" {
                    let mode = field("mode").and_then(Value::as_str).unwrap_or("away");
                    parts.push(arm_text(mode));
                } else {
                    parts.push(arm_text(action));
                }
            }
        }
        "cover" | "garage_door" | "blind" | "window_covering" => {
            let target = field("action")
                .or_else(|| field("target_state"))
                .and_then(Value::as_str);
            match target {
                Some("open") => parts.push("Open".to_owned()),
                Some("close" | "closed") => parts.push("Close".to_owned()),
                Some("stop") => parts.push("Stop".to_owned()),
                _ => {
                    if let Some(position) = field("position").and_then(number) {
                        parts.push(format!("Move to {}", percent(position, position <= 1.0)));
                    } else if let Some(position) = field("target_position").and_then(number) {
                        parts.push(format!("Move to {}", percent(position, true)));
                    }
                }
            }
        }
        "brightness" => {
            if let Some(level) = field("level").and_then(number) {
                let fraction = direct && level <= 1.0;
                parts.push(format!("Set brightness to {}", percent(level, fraction)));
            }
        }
        "thermostat" | "climate" | "hvac" => {
            if let Some(mode) = field("mode").and_then(Value::as_str) {
                parts.push(format!("Switch to {}", sentence(mode).to_lowercase()));
            }
            let target = field("target_celsius").or_else(|| field("target_temp"));
            if let Some(celsius) = target.and_then(number) {
                parts.push(format!("Set to {} °C", whole(celsius)));
            }
        }
        "valve" => match field("active").and_then(Value::as_bool) {
            Some(true) => parts.push("Turn on".to_owned()),
            Some(false) => parts.push("Turn off".to_owned()),
            None => {}
        },
        "media_player" | "tv" => {
            if let Some(volume) = field("volume").and_then(number) {
                parts.push(format!("Set volume to {}", percent(volume, volume <= 1.0)));
            } else if let Some(action) = field("action").and_then(Value::as_str) {
                parts.push(sentence(action));
            }
        }
        "scene.activate" => {
            if let Some(id) = field("id").and_then(Value::as_str) {
                parts.push(format!(
                    "Activate the scene {}",
                    human_name_from_segment(id)
                ));
            }
        }
        _ => {}
    }

    if parts.is_empty() {
        if let Some(on) = field("on").and_then(Value::as_bool) {
            parts.push(if on { "Turn on" } else { "Turn off" }.to_owned());
            if let Some(speed) = field("speed").and_then(number) {
                parts.push(format!("speed {}", percent(speed, speed <= 1.0)));
            }
        }
    }
    if parts.is_empty() {
        if let Some(object) = payload.as_object() {
            for (key, value) in object.iter().take(4) {
                let shown = match value {
                    Value::Bool(true) => "on".to_owned(),
                    Value::Bool(false) => "off".to_owned(),
                    Value::Number(n) => n.to_string(),
                    Value::String(s) => sentence(s).to_lowercase(),
                    _ => continue,
                };
                let name = sentence(key).to_lowercase();
                parts.push(format!("set {name} to {shown}"));
            }
            if let Some(first) = parts.first_mut() {
                *first = sentence(first);
            }
        }
    }
    if parts.is_empty() {
        "Change settings".to_owned()
    } else {
        parts.join(", ")
    }
}

/// The part of `path` that names its device: the last segment, except that a numbered channel
/// of a device (`/shelly/driveway-gate/cover/0`) is named after the device it belongs to.
fn device_segment(path: &str) -> &str {
    const CHANNEL_KINDS: [&str; 7] = ["cover", "switch", "light", "relay", "input", "output", "channel"];
    let segments: Vec<&str> = path.split('/').filter(|segment| !segment.is_empty()).collect();
    let mut end = segments.len();
    let numbered = |segment: &str| !segment.is_empty() && segment.chars().all(|c| c.is_ascii_digit());
    if end > 1 && numbered(segments[end - 1]) {
        end -= 1;
        if end > 1 && CHANNEL_KINDS.contains(&segments[end - 1]) {
            end -= 1;
        }
    }
    segments.get(end.wrapping_sub(1)).copied().unwrap_or(path)
}

/// The wire form of one pending approval. `payload` is the request's verified payload (see
/// [`verified_payload`]), when the hub received the request itself.
pub fn to_pending_approval(tracked: &TrackedAsk, payload: Option<&Value>) -> PendingApproval {
    let ask = &tracked.ask;
    let path = ask.path.as_str();
    let device_name = match human_name_from_segment(device_segment(path)) {
        name if name.is_empty() => path.to_owned(),
        name => name,
    };
    PendingApproval {
        id: ask.approval_id,
        device_path: ask.path.clone(),
        device_name,
        action: action_text(ask.schema.as_str()),
        requested_by: match &tracked.asked_by {
            Some(AskedBy::Routine(name)) => format!("Routine {name}"),
            _ => requester_text(&ask.principal),
        },
        reason: match &tracked.asked_by {
            Some(AskedBy::Routine(name)) => {
                format!("The routine {name} asks for this change when it runs.")
            }
            Some(AskedBy::Scene(name)) => format!(
                "Part of the scene {name}, activated by {}.",
                requester_text(&ask.principal)
            ),
            None if ask.explicit => ask.reason.clone(),
            None => reason_text(&ask.reason),
        },
        created_ms: tracked.announced_at.timestamp_millis(),
        expires_ms: ask.expires_at.timestamp_millis(),
        change: payload.map(|payload| change_text(ask.schema.as_str(), payload)),
        payload: payload.cloned(),
        schema: ask.schema.clone(),
        principal: ask.principal.clone(),
        correlation_id: ask.correlation_id,
        payload_hash: ask.payload_hash.clone(),
        expires_at: ask.expires_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone};
    use wrath_protocol::{
        CorrelationId, EventId, GrantTarget, Path, PathGlob, SchemaName, SchemaPattern, ThingId,
    };

    fn at(secs: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap() + Duration::seconds(secs)
    }

    fn ask(n: u128, requester: &str, path: &str, expires: i64) -> GrantAskPayload {
        let id = Uuid::from_u128(n);
        GrantAskPayload {
            approval_id: id,
            correlation_id: CorrelationId(id),
            payload_hash: "ab".repeat(32),
            expires_at: at(expires),
            principal: PrincipalId::new(requester).unwrap(),
            thing_id: ThingId { id, generation: 1 },
            path: Path::new(path).unwrap(),
            schema: SchemaName::parse("lock.request@1").unwrap(),
            request_event_id: EventId(id),
            explicit: false,
            reason: "grant requires explicit human approval".to_owned(),
        }
    }

    fn grant(principal: &str, action: BusAction, glob: &str, effect: GrantEffect) -> Grant {
        Grant::new(
            PrincipalId::new(principal).unwrap(),
            action,
            GrantTarget::PathGlob(PathGlob::new(glob).unwrap()),
            SchemaPattern::Any,
            effect,
            PrincipalId::root(),
        )
    }

    #[test]
    fn the_index_remembers_forgets_prunes_and_stays_bounded() {
        let mut index = ApprovalIndex::new();
        let first = ask(1, "/principals/agent", "/home/hall/front-door", 60);
        let second = ask(2, "/principals/agent", "/home/hall/back-door", 600);
        index.record(first.clone(), at(0));
        let source = AskedBy::Scene("Evening".into());
        index.asked_by(second.correlation_id, source.clone());
        index.record(second.clone(), at(1));
        // Independent observer queues can deliver either half of the join first.
        index.asked_by(first.correlation_id, source.clone());
        assert_eq!(index.tracked()[0].asked_by.as_ref(), Some(&source));
        index.record(first.clone(), at(2));
        assert_eq!(index.len(), 2);
        assert!(index.tracked().iter().all(|entry| entry.asked_by.as_ref() == Some(&source)));
        assert_eq!(index.tracked()[0].ask.approval_id, first.approval_id);

        index.prune_expired(at(61));
        assert_eq!(index.len(), 1);
        index.forget(second.approval_id);
        assert!(index.is_empty());

        for n in 0..(MAX_TRACKED_APPROVALS + 5) {
            index.record(ask(n as u128, "/principals/agent", "/home/hall/door", 600), at(0));
        }
        assert_eq!(index.len(), MAX_TRACKED_APPROVALS);
        assert_eq!(index.tracked().len(), MAX_TRACKED_APPROVALS);
        assert_eq!(index.tracked()[0].ask.approval_id, Uuid::from_u128(5));
    }

    #[test]
    fn asks_are_visible_to_the_requester_and_to_approvers_only() {
        let pending = ask(1, "/principals/agent", "/home/hall/front-door", 600);
        let agent = PrincipalId::new("/principals/agent").unwrap();
        let owner = PrincipalId::new("/principals/alex").unwrap();
        let guest = PrincipalId::new("/principals/guest").unwrap();
        assert!(visible_to(&pending, &agent, &[], at(0)));

        let approver = [grant(
            "/principals/alex",
            BusAction::Approve,
            "/home/**",
            GrantEffect::Allow,
        )];
        assert!(visible_to(&pending, &owner, &approver, at(0)));

        let reader = [grant(
            "/principals/guest",
            BusAction::Receive,
            "/**",
            GrantEffect::Allow,
        )];
        assert!(!visible_to(&pending, &guest, &reader, at(0)));

        let elsewhere = [grant(
            "/principals/guest",
            BusAction::Approve,
            "/garden/**",
            GrantEffect::Allow,
        )];
        assert!(!visible_to(&pending, &guest, &elsewhere, at(0)));

        let denied = [
            grant(
                "/principals/alex",
                BusAction::Approve,
                "/**",
                GrantEffect::Allow,
            ),
            grant(
                "/principals/alex",
                BusAction::Approve,
                "/home/hall/**",
                GrantEffect::Deny,
            ),
        ];
        assert!(!visible_to(&pending, &owner, &denied, at(0)));
    }

    #[test]
    fn a_channel_of_a_device_is_named_after_its_device_never_its_number() {
        for (path, name) in [
            ("/shelly/driveway-gate/cover/0", "Driveway Gate"),
            ("/shelly/garage/switch/1", "Garage"),
            ("/home/hall/front-door", "Front Door"),
        ] {
            let tracked = TrackedAsk {
                ask: ask(1, "/principals/alex", path, 90),
                announced_at: at(30),
                asked_by: None,
            };
            assert_eq!(to_pending_approval(&tracked, None).device_name, name, "{path}");
        }
    }

    #[test]
    fn the_wire_form_uses_plain_words_and_keeps_the_technical_details() {
        let pending = ask(1, "/principals/kitchen-agent", "/home/hall/front-door", 90);
        let tracked = TrackedAsk {
            ask: pending.clone(),
            announced_at: at(30),
            asked_by: None,
        };
        let wire = to_pending_approval(&tracked, None);
        assert_eq!(wire.device_name, "Front Door");
        assert_eq!(wire.action, "Change lock");
        assert_eq!(wire.requested_by, "Kitchen Agent");
        assert_eq!(
            wire.reason,
            "Your access rules ask for approval before this change."
        );
        assert_eq!(wire.created_ms, at(30).timestamp_millis());
        assert_eq!(wire.expires_ms, at(90).timestamp_millis());
        assert_eq!(wire.payload_hash, pending.payload_hash);
        assert_eq!(wire.correlation_id, pending.correlation_id);

        assert_eq!(requester_text(&PrincipalId::root()), "Hub owner");
        assert_eq!(
            action_text("security_system.request@1"),
            "Change security system"
        );
        assert!(
            reason_text("newly mounted Thing matched non-pinned grant").contains("added recently")
        );
    }
    #[test]
    fn the_requested_change_reads_as_words() {
        use serde_json::json;
        assert_eq!(
            change_text("lock.request@1", &json!({"locked": false})),
            "Unlock"
        );
        assert_eq!(change_text("lock@1", &json!({"target_state": 1})), "Lock");
        assert_eq!(change_text("switch@1", &json!({"on": true})), "Turn on");
        assert_eq!(change_text("blind@1", &json!({"target_position": 0.4})), "Move to 40%");
        assert_eq!(
            change_text("brightness@1", &json!({"level": 0.4})),
            "Set brightness to 40%"
        );
        assert_eq!(
            change_text("brightness.request@1", &json!({"level": 40})),
            "Set brightness to 40%"
        );
        assert_eq!(
            change_text("thermostat@1", &json!({"target_celsius": 21.5})),
            "Set to 21.5 °C"
        );
        assert_eq!(
            change_text("cover@1", &json!({"action": "open", "position": 1.0})),
            "Open"
        );
        assert_eq!(
            change_text("cover@1", &json!({"position": 0.5})),
            "Move to 50%"
        );
        assert_eq!(
            change_text(
                "security_system.request@1",
                &json!({"target_state": "armed_away"})
            ),
            "Arm away"
        );
        assert_eq!(
            change_text("alarm.control@1", &json!({"action": "disarm"})),
            "Disarm"
        );
        assert_eq!(
            change_text("fan@1", &json!({"on": true, "speed": 60})),
            "Turn on, speed 60%"
        );
        assert_eq!(
            change_text(
                "sprinkler.request@1",
                &json!({"zone_mode": "eco", "minutes": 5})
            ),
            "Set minutes to 5, set zone mode to eco"
        );
        assert_eq!(change_text("x@1", &json!(null)), "Change settings");
        for text in [
            change_text("lock@1", &json!({"locked": true})),
            change_text("odd@1", &json!({"a": [1, 2]})),
        ] {
            assert!(
                !text.contains('\u{00B7}') && !text.contains('\u{2014}'),
                "{text}"
            );
            assert!(!text.contains('{'), "{text}");
        }
    }

    #[test]
    fn only_a_payload_matching_the_hash_is_shown() {
        use serde_json::json;
        let mut pending = ask(1, "/principals/agent", "/home/hall/front-door", 600);
        let payload = json!({"locked": false});
        pending.payload_hash =
            compute_request_payload_hash(pending.thing_id, &pending.schema, &payload);
        let mut in_flight = InFlightRequests::new();
        assert!(verified_payload(&pending, &in_flight).is_none());

        in_flight.insert(pending.correlation_id, json!({"locked": true}));
        assert!(
            verified_payload(&pending, &in_flight).is_none(),
            "a payload that does not hash to the ask is never shown"
        );

        in_flight.insert(pending.correlation_id, payload.clone());
        assert_eq!(verified_payload(&pending, &in_flight), Some(&payload));
        let wire = to_pending_approval(
            &TrackedAsk {
                ask: pending.clone(),
                announced_at: at(0),
                asked_by: None,
            },
            verified_payload(&pending, &in_flight),
        );
        assert_eq!(wire.change.as_deref(), Some("Unlock"));
        assert_eq!(wire.payload, Some(payload));

        in_flight.remove(&pending.correlation_id);
        assert!(in_flight.is_empty());
    }
}
