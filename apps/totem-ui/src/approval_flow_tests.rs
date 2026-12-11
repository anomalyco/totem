//! Approvals as a real hub raises them: by a routine or scene on its own trigger, or by a
//! family member's change. Who asked and what would change come from the hub's own list; an
//! approval says when it expires and leaves the app once it has; a token that may not answer
//! approvals sees its own change waiting instead of Allow and Deny.

use serde_json::{Value, json};

use crate::devices::command::{ArmMode, DeviceAction};
use crate::devices::ui::DeviceMsg;
use crate::integrations::HubApproval;
use crate::protocol::{
    Causality, Event, EventKind, Grant, GrantEffect, Provenance, ThingId,
};
use crate::state::{ConnectionStatus, Effect, Msg, State, update};

const PANEL: &str = "/home/hallway/alarm";
const FAMILY: &str = "/principals/check-family";
const T0: u64 = 1_796_523_550_000;

fn signed_in(principal: &str) -> State {
    let mut s = State {
        connection: ConnectionStatus::Connected {
            bus_id: "home".to_owned(),
            principal: principal.to_owned(),
            grant_epoch: 1,
        },
        preview_mode: false,
        ..State::default()
    };
    s.approvals.clear();
    s
}

/// A family token: it may ask for a change to the alarm, never answer an approval.
fn family() -> State {
    let mut s = signed_in(FAMILY);
    s.grants = vec![
        grant("request", "/**", GrantEffect::Allow),
        grant("approve", "/**", GrantEffect::Deny),
    ];
    s
}

fn grant(action: &str, glob: &str, effect: GrantEffect) -> Grant {
    serde_json::from_value(json!({
        "id": format!("g-{action}"), "principal": FAMILY, "action": action,
        "target": { "kind": "path_glob", "value": glob }, "schema": { "kind": "any" },
        "effect": match effect { GrantEffect::Allow => "allow", GrantEffect::Ask => "ask", GrantEffect::Deny => "deny" },
    }))
    .expect("a grant")
}

fn bus_event(id: &str, schema: &str, payload: Value) -> Msg {
    Msg::EventReceived(Box::new(Event {
        id: id.to_owned(),
        thing_id: ThingId { id: "0196a100-0000-7000-8000-0000000000b5".to_owned(), generation: 1 },
        path: "/system/bus".to_owned(),
        schema: schema.to_owned(),
        timestamp: "2026-12-06T02:19:10Z".to_owned(),
        payload,
        kind: EventKind::Fact,
        causality: Causality {
            trace_id: "t-ask".to_owned(),
            caused_by: None,
            hop_count: 1,
            visited_buses: Vec::new(),
        },
        provenance: Provenance::default(),
        emitter: "/system/bus".to_owned(),
        idempotency_key: None,
    }))
}

fn ask(id: &str, principal: &str) -> Msg {
    bus_event(
        &format!("ev-ask-{id}"),
        "grant.ask@1",
        json!({
            "approval_id": id, "correlation_id": format!("corr-{id}"), "payload_hash": "e47e",
            "expires_at": "2026-12-06T02:24:10Z", "principal": principal,
            "thing_id": { "id": "0196a100-0000-7000-8000-0000000000a1", "generation": 1 },
            "path": PANEL, "schema": "security_system.request@1", "request_event_id": "ev-unseen",
            "reason": "a person must approve this request on a Critical Thing first"
        }),
    )
}

fn hub_listed(id: &str, requested_by: &str, principal: &str, expires_ms: u64) -> HubApproval {
    serde_json::from_value(json!({
        "id": id, "device_path": PANEL, "device_name": "Panel", "action": "Change security system",
        "requested_by": requested_by,
        "reason": format!("The routine {requested_by} asks for this change when it runs."),
        "created_ms": expires_ms - 300_000, "expires_ms": expires_ms,
        "change": "Arm away", "payload": { "target_state": "armed_away" },
        "schema": "security_system.request@1", "principal": principal,
        "correlation_id": format!("corr-{id}"), "payload_hash": "e47e",
        "expires_at": "2026-12-06T02:24:10Z"
    }))
    .expect("an approval")
}

#[test]
fn a_live_approval_takes_who_asked_and_what_it_changes_from_the_hubs_list() {
    let mut s = signed_in("/principals/root");
    let effects = update(&mut s, ask("ap-1", "/adapters/flow"));
    assert!(effects.contains(&Effect::LoadApprovals), "the hub's list says who asked: {effects:?}");
    // Until then nothing from the hub's insides is shown.
    let shown = format!("{} {}", s.approvals[0].headline, s.approvals[0].reason_line());
    assert!(!shown.contains("Flow") && !shown.contains("Thing"), "{shown}");

    let _ = update(
        &mut s,
        Msg::ApprovalsLoaded(vec![hub_listed("ap-1", "Routine Arm when the porch light goes on", "/adapters/flow", T0 + 300_000)]),
    );
    let item = &s.approvals[0];
    assert_eq!(item.headline, "Routine Arm when the porch light goes on wants to update Panel");
    assert_eq!(item.change_line(), Some("Arm away"));
    assert_eq!(item.reason_line(), "The routine Routine Arm when the porch light goes on asks for this change when it runs.");
    assert!(item.payload.is_some(), "it can be allowed");
    assert_eq!(item.expires_ms, Some(T0 + 300_000));

    // Answered anywhere: the hub's word, then its list without it.
    let effects = update(
        &mut s,
        bus_event(
            "ev-answer-1",
            "grant.approved@1",
            json!({ "approval_id": "ap-1", "correlation_id": "corr-ap-1", "payload_hash": "e47e",
                    "expires_at": "2026-12-06T02:24:10Z", "approved": true }),
        ),
    );
    assert!(s.approvals.is_empty());
    assert!(effects.contains(&Effect::LoadApprovals));
}

#[test]
fn an_approval_says_when_it_expires_and_leaves_once_it_has() {
    use crate::approval_words::expires_in;
    assert_eq!(expires_in(T0 + 300_000, T0), "expires in 5 min");
    assert_eq!(expires_in(T0 + 61_000, T0), "expires in 2 min");
    assert_eq!(expires_in(T0 + 45_000, T0), "expires in 45 s");
    assert_eq!(expires_in(T0, T0), "expires now");
    // The hub's expiry, as GET /v1/approvals gives it in both forms.
    assert_eq!(crate::approval_words::timestamp_ms("2026-12-06T02:24:10.697706Z"), Some(1_796_523_850_697));
    assert_eq!(crate::approval_words::timestamp_ms("2026-12-06T02:24:10Z"), Some(1_796_523_850_000));

    let mut s = signed_in("/principals/root");
    s.clock_ms = T0;
    let effects = update(
        &mut s,
        Msg::ApprovalsLoaded(vec![hub_listed("soon", "Alex", FAMILY, T0 + 30_000), hub_listed("later", "Sam", FAMILY, T0 + 300_000)]),
    );
    assert!(
        effects.iter().any(|e| matches!(e, Effect::ScheduleClock { delay_ms: 1_000 })),
        "a waiting approval keeps the clock going: {effects:?}"
    );
    s.clock_ms = T0 + 31_000;
    let effects = update(&mut s, Msg::ClockTick);
    let ids: Vec<&str> = s.approvals.iter().map(|a| a.ask.approval_id.as_str()).collect();
    assert_eq!(ids, ["later"], "the expired one is gone");
    assert_eq!(s.clock_ms, T0 + 31_000);
    assert!(effects.iter().any(|e| matches!(e, Effect::ScheduleClock { delay_ms: 15_000 })));
    s.clock_ms = T0 + 300_000;
    let effects = update(&mut s, Msg::ClockTick);
    assert!(s.approvals.is_empty());
    assert!(!effects.iter().any(|e| matches!(e, Effect::ScheduleClock { .. })), "nothing left to count down");
}

#[test]
fn a_token_that_cannot_answer_sees_its_change_waiting_never_allow() {
    let mut s = family();
    assert!(!s.may_answer_approvals());
    assert!(signed_in("/principals/root").may_answer_approvals());

    // A protected change from this token waits as long as an approval lasts.
    let effects = update(&mut s, Msg::Device(DeviceMsg::Run { path: PANEL.to_owned(), action: DeviceAction::AlarmArm(ArmMode::Night) }));
    let [Effect::SendRequest { body, .. }] = effects.as_slice() else { panic!("one request: {effects:?}") };
    assert_eq!(body.deadline_ms, crate::state::APPROVAL_WAIT_MS);
    let mut root = signed_in("/principals/root");
    let effects = update(&mut root, Msg::Device(DeviceMsg::Run { path: PANEL.to_owned(), action: DeviceAction::AlarmArm(ArmMode::Night) }));
    let [Effect::SendRequest { body, .. }] = effects.as_slice() else { panic!("one request: {effects:?}") };
    assert_eq!(body.deadline_ms, crate::state::DEFAULT_REQUEST_DEADLINE_MS, "the owner's goes straight");

    // The hub holds it: the row says so, and so does Home, without Allow.
    let _ = update(&mut s, ask("mine", FAMILY));
    assert_eq!(s.devices.pending_label(PANEL).as_deref(), Some("Waiting for approval"));
    assert!(s.approvals[0].asked_by_me);
    assert_eq!(s.approvals[0].headline, "Your change to Alarm is waiting for approval");
    let _ = update(&mut s, Msg::ApprovalsLoaded(vec![hub_listed("mine", "Check family", FAMILY, T0 + 300_000)]));
    assert!(s.approvals[0].asked_by_me);
    assert_eq!(s.approvals[0].headline, "Your change to Panel is waiting for approval");
    assert_eq!(s.approvals[0].change_line(), Some("Arm away"));
}

#[test]
fn someone_elses_refused_change_never_raises_this_apps_banner() {
    // An assistant's change to the alarm is refused; the owner's app hears the refusal too.
    let mut s = signed_in("/principals/root");
    let refused = Msg::EventReceived(Box::new(Event {
        id: "ev-refused".to_owned(),
        thing_id: ThingId { id: "0196a100-0000-7000-8000-0000000000a1".to_owned(), generation: 1 },
        path: PANEL.to_owned(),
        schema: "security_system.request@1".to_owned(),
        timestamp: "2026-12-06T02:19:10Z".to_owned(),
        payload: json!({}),
        kind: EventKind::Rejection { correlation_id: "corr-agent".to_owned(), reason: json!({ "kind": "denied" }) },
        causality: Causality { trace_id: "t".to_owned(), caused_by: None, hop_count: 1, visited_buses: Vec::new() },
        provenance: Provenance::default(),
        emitter: "/system/bus".to_owned(),
        idempotency_key: None,
    }));
    let _ = update(&mut s, refused);
    assert_eq!(s.last_error, None);
}

#[test]
fn a_device_failing_someone_elses_change_never_raises_this_apps_banner() {
    // A scene's change to a relay that stopped answering fails; every app hears the failure.
    let mut s = signed_in("/principals/check-guest");
    let failed = Msg::EventReceived(Box::new(Event {
        id: "ev-failed".to_owned(),
        thing_id: ThingId { id: "0196a100-0000-7000-8000-0000000000a1".to_owned(), generation: 1 },
        path: PANEL.to_owned(),
        schema: "adapter.error@1".to_owned(),
        timestamp: "2026-12-06T02:19:10Z".to_owned(),
        payload: json!({ "ok": false, "code": "confirmation_timeout", "message": "no answer" }),
        kind: EventKind::Response { correlation_id: "corr-scene".to_owned() },
        causality: Causality { trace_id: "t".to_owned(), caused_by: None, hop_count: 1, visited_buses: Vec::new() },
        provenance: Provenance::default(),
        emitter: "/adapters/alarm".to_owned(),
        idempotency_key: None,
    }));
    let _ = update(&mut s, failed);
    assert_eq!(s.last_error, None);
}

#[test]
fn a_refused_change_says_the_hubs_sentence_once_on_its_row() {
    // An assistant arms the alarm: the hub tells the refusal on the live stream first, then
    // answers the request with 403 and its sentence.
    let mut s = family();
    s.grants.push(grant("request", "/**", GrantEffect::Deny));
    let _ = update(&mut s, Msg::Device(DeviceMsg::Run { path: PANEL.to_owned(), action: DeviceAction::AlarmArm(ArmMode::Away) }));
    let _ = update(
        &mut s,
        Msg::EventReceived(Box::new(Event {
            id: "ev-denied".to_owned(),
            thing_id: ThingId { id: "0196a100-0000-7000-8000-0000000000a1".to_owned(), generation: 1 },
            path: PANEL.to_owned(),
            schema: "alarm.control@1".to_owned(),
            timestamp: "2026-12-06T02:19:10Z".to_owned(),
            payload: json!({}),
            kind: EventKind::Rejection { correlation_id: "corr-mine".to_owned(), reason: json!({ "kind": "denied" }) },
            causality: Causality { trace_id: "t".to_owned(), caused_by: None, hop_count: 1, visited_buses: Vec::new() },
            provenance: Provenance::default(),
            emitter: "/system/bus".to_owned(),
            idempotency_key: None,
        })),
    );
    let hub_said = "Your access does not allow that change, or no one approved it. Ask someone in the household with full access.";
    let _ = update(&mut s, Msg::RequestRefused { path: PANEL.to_owned(), message: hub_said.to_owned() });
    assert_eq!(s.devices.failures.get(PANEL).map(String::as_str), Some(hub_said), "the hub's words on the row");
    assert_eq!(s.last_error, None, "said once, on the row");
}
