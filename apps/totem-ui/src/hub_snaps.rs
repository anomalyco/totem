//! Headless snapshot scenes for what the hub gained: numbers, a choice, a counter, a timer and
//! a group that live in the hub; a device that is not answering, its time read in the home's
//! zone; approvals a routine asked for and a family member's change waiting for one; a
//! routine's last run; a scene that names the device that did not answer; and what a family
//! member or a guest is offered.
//!
//! Each scene starts from the demo home, adds the hub's devices the way its answers would, and
//! gets the rest through the same messages the hub and a press send.

use std::collections::BTreeMap;

use rune::ColorScheme;
use serde_json::{Value, json};

use crate::devices::command::{ArmMode, DeviceAction};
use crate::devices::demo::paths;
use crate::devices::ui::DeviceMsg;
use crate::integrations::HubApproval;
use crate::protocol::{
    Causality, Event, EventKind, FLOW_MANAGEMENT_PATH, Grant, Provenance, ThingId, ThingRecord,
};
use crate::state::{ConnectionStatus, HomeLayout, Msg, RoutinesTab, Section, State, update};

/// Scene name, dark or light, window size in points, and setup.
pub type HubScene = (&'static str, bool, (u32, u32), fn(&mut State));

const WIDE: (u32, u32) = (1280, 800);
const PHONE: (u32, u32) = (390, 844);
const TALL: (u32, u32) = (1280, 1400);
/// The demo home's "now" (`fixtures::DEMO_NOW`), in Unix milliseconds.
const NOW_MS: u64 = 1_796_150_700_000;

fn start(s: &mut State, dark: bool, principal: &str) {
    *s = State::default();
    s.color_scheme = if dark { ColorScheme::Dark } else { ColorScheme::Light };
    s.approvals.clear();
    s.preview_mode = false;
    s.connection = ConnectionStatus::Connected {
        bus_id: "home".to_owned(),
        principal: principal.to_owned(),
        grant_epoch: 1,
    };
    s.clock_ms = Some(NOW_MS);
    // A home far from UTC: every time on screen is the home's.
    s.home_zone = Some(crate::activity::HomeZone { name: Some("Pacific/Kiritimati".to_owned()), offset_now: 840, offsets: Vec::new() });
}

fn grant(action: &str, effect: &str) -> Grant {
    serde_json::from_value(json!({
        "id": format!("g-{action}"), "principal": "/principals/sam", "action": action,
        "target": { "kind": "path_glob", "value": "/**" }, "schema": { "kind": "any" }, "effect": effect,
    }))
    .expect("a grant")
}

/// A family member's token: may ask for a change to the alarm, never answer an approval.
fn family(s: &mut State, dark: bool) {
    start(s, dark, "/principals/sam");
    s.grants = vec![grant("request", "allow"), grant("approve", "deny")];
}

fn thing(path: &str, owner: &str, emitted: &[&str], accepted: &[&str]) -> ThingRecord {
    ThingRecord {
        thing_id: ThingId { id: format!("thing-{}", path.replace('/', "-")), generation: 1 },
        primary_path: path.to_owned(),
        aliases: Vec::new(),
        schemas_emitted: emitted.iter().map(|s| (*s).to_owned()).collect(),
        schemas_accepted: accepted.iter().map(|s| (*s).to_owned()).collect(),
        owner: Some(owner.to_owned()),
        created_at: String::new(),
        mount_timestamps: BTreeMap::new(),
    }
}

fn fact(id: &str, path: &str, schema: &str, at: &str, payload: Value) -> Msg {
    Msg::EventReceived(Box::new(Event {
        id: id.to_owned(),
        thing_id: ThingId { id: format!("thing-{}", path.replace('/', "-")), generation: 1 },
        path: path.to_owned(),
        schema: schema.to_owned(),
        timestamp: at.to_owned(),
        payload,
        kind: EventKind::Fact,
        causality: Causality { trace_id: format!("t-{id}"), caused_by: None, hop_count: 1, visited_buses: Vec::new() },
        provenance: Provenance::default(),
        emitter: "/adapters/helpers".to_owned(),
        idempotency_key: None,
    }))
}

/// The hub's own devices on Home: a number, a choice, a counter, a timer, a group of two
/// switches, and a relay whose integration can't reach it.
fn hub_devices(s: &mut State) {
    let add = |s: &mut State, path: &str, owner: &str, emitted: &[&str], accepted: &[&str]| {
        s.things.push(thing(path, owner, emitted, accepted));
    };
    add(s, "/helpers/volume", "/adapters/helpers", &["helper.number@1"], &["helper.number.request@1"]);
    add(s, "/helpers/house-mode", "/adapters/helpers", &["helper.select@1"], &["helper.select.request@1"]);
    add(s, "/helpers/visits", "/adapters/helpers", &["helper.counter@1"], &["helper.counter.request@1"]);
    add(s, "/helpers/tea-timer", "/adapters/helpers", &["helper.timer@1"], &["helper.timer.request@1"]);
    add(s, "/helpers/all-lights", "/adapters/helpers", &["group.switch@1", "switch@1"], &["switch@1"]);
    add(s, "/shelly/kitchen-lamp/switch/0", "/adapters/shelly-kitchen-lamp", &["switch@1"], &["switch@1"]);
    add(s, "/shelly/kitchen-lamp/connection", "/adapters/shelly-kitchen-lamp", &["adapter.health@1"], &[]);
    let at = "2026-12-01T18:40:00Z";
    let facts = [
        ("/helpers/volume", "helper.number@1", json!({ "value": 43.0, "min": 0.0, "max": 100.0, "step": 1.0 })),
        ("/helpers/house-mode", "helper.select@1", json!({ "option": "away", "options": ["home", "away", "night"] })),
        ("/helpers/visits", "helper.counter@1", json!({ "value": 1, "step": 1 })),
        ("/helpers/tea-timer", "helper.timer@1", json!({ "state": "active", "duration_secs": 600.0, "remaining_secs": 423.0 })),
        ("/helpers/all-lights", "group.switch@1", json!({ "any_on": true, "all_on": false, "on_count": 1, "member_count": 2, "unknown_count": 0 })),
        ("/helpers/all-lights", "switch@1", json!({ "on": true })),
        ("/shelly/kitchen-lamp/switch/0", "switch@1", json!({ "on": true })),
        ("/shelly/kitchen-lamp/switch/0", "name@1", json!({ "name": "Kitchen Lamp" })),
    ];
    for (n, (path, schema, payload)) in facts.into_iter().enumerate() {
        let _ = update(s, fact(&format!("0196a1f0-0000-7000-8000-{n:012x}"), path, schema, at, payload));
    }
    // The relay stopped answering at 18:42 UTC: 8:42 AM the next day in the home's zone.
    let _ = update(
        s,
        fact(
            "0196a1f0-0000-7000-8000-0000000000ff",
            "/shelly/kitchen-lamp/connection",
            "adapter.health@1",
            "2026-12-01T18:42:00Z",
            json!({ "adapter": "/adapters/shelly-kitchen-lamp", "status": "disconnected",
                    "reason": "Could not connect: the device did not answer in time" }),
        ),
    );
}

fn routine_approval() -> HubApproval {
    serde_json::from_value(json!({
        "id": "0196a1f1-0000-7000-8000-0000000000a1", "device_path": paths::ALARM, "device_name": "Alarm",
        "action": "Change security system", "requested_by": "Routine Arm the alarm when the porch light goes on",
        "reason": "The routine Arm the alarm when the porch light goes on asks for this change when it runs.",
        "created_ms": NOW_MS, "expires_ms": NOW_MS + 300_000, "change": "Arm away",
        "payload": { "target_state": "armed_away" }, "schema": "security_system.request@1",
        "principal": "/adapters/flow", "correlation_id": "0196a1f1-0000-7000-8000-0000000000c1",
        "payload_hash": "e47ef038", "expires_at": "2026-12-01T18:50:00Z"
    }))
    .expect("an approval")
}

fn owner_home(s: &mut State, dark: bool) {
    start(s, dark, "/principals/root");
    s.section = Section::Home;
    s.home_layout = HomeLayout::List;
    hub_devices(s);
    // The hub's own devices are in no room yet.
    s.selected_room = s.room_key_for(crate::rooms::NO_ROOM);
}

fn owner_approval(s: &mut State, dark: bool) {
    owner_home(s, dark);
    let _ = update(s, Msg::ApprovalsLoaded(vec![routine_approval()]));
    // Where the alarm is, so its approval is on the page.
    s.selected_room = s.room_key_for("Hallway");
}

/// A family member armed the alarm for the night: the hub holds it for the owner.
fn family_waiting(s: &mut State, dark: bool) {
    family(s, dark);
    s.section = Section::Home;
    s.selected_room = s.room_key_for("Hallway");
    let _ = update(s, Msg::Device(DeviceMsg::Run { path: paths::ALARM.to_owned(), action: DeviceAction::AlarmArm(ArmMode::Night) }));
    let mut held = routine_approval();
    held.id = "0196a1f1-0000-7000-8000-0000000000a2".to_owned();
    held.requested_by = "Sam".to_owned();
    held.principal = "/principals/sam".to_owned();
    held.change = Some("Arm night".to_owned());
    held.payload = Some(json!({ "target_state": "armed_night" }));
    held.reason = "Your access rules ask for approval before this change.".to_owned();
    let _ = update(
        s,
        Msg::EventReceived(Box::new(Event {
            id: "0196a1f2-0000-7000-8000-0000000000e1".to_owned(),
            thing_id: ThingId { id: "bus".to_owned(), generation: 1 },
            path: "/system/bus".to_owned(),
            schema: "grant.ask@1".to_owned(),
            timestamp: "2026-12-01T18:45:00Z".to_owned(),
            payload: json!({
                "approval_id": held.id, "correlation_id": held.correlation_id, "payload_hash": held.payload_hash,
                "expires_at": "2026-12-01T18:50:00Z", "principal": "/principals/sam",
                "thing_id": { "id": "alarm", "generation": 1 }, "path": paths::ALARM,
                "schema": "security_system.request@1", "request_event_id": "", "reason": held.reason
            }),
            kind: EventKind::Fact,
            causality: Causality { trace_id: "t-ask".to_owned(), caused_by: None, hop_count: 1, visited_buses: Vec::new() },
            provenance: Provenance::default(),
            emitter: "/system/bus".to_owned(),
            idempotency_key: None,
        })),
    );
    let _ = update(s, Msg::ApprovalsLoaded(vec![held]));
}

/// The routines list as the hub lists it, with how each routine's last run went.
fn routines_with_runs(s: &mut State) {
    s.section = Section::Routines;
    s.routines_live = true;
    let runs = json!({
        "flow-front-door-night": { "outcome": "failed", "at": "2026-12-01T18:30:00Z",
            "summary": "Didn't finish: no one allowed the change to Front Lock in time." },
        "flow-patio-sunset": { "outcome": "not_today", "at": "2026-12-01T12:00:00Z",
            "summary": "Won't run today: the sun does not set here today." },
        "flow-patio-off-11pm": { "outcome": "missed", "at": "2026-12-01T11:00:00Z",
            "summary": "Missed: the hub was not running at 11:00 PM." },
        "flow-studio-motion": { "outcome": "ran", "at": "2026-12-01T18:00:00Z", "summary": "Ran." },
    });
    let flows: Vec<Value> = s.flows.iter().filter_map(|f| f.raw_spec.clone()).collect();
    if flows.is_empty() {
        // The demo's routines carry no hub spec: their last runs are set as the list would.
        for flow in &mut s.flows {
            flow.last_run = runs.get(&flow.id).and_then(|r| r.get("summary")).and_then(Value::as_str).map(str::to_owned);
        }
    }
}

fn scene_answer(s: &mut State) {
    s.section = Section::Routines;
    s.routines_tab = RoutinesTab::Scenes;
    s.routines_live = true;
    let _ = update(s, Msg::RefreshRoutines);
    let _ = update(
        s,
        Msg::EventReceived(Box::new(Event {
            id: "0196a1f3-0000-7000-8000-0000000000e1".to_owned(),
            thing_id: ThingId { id: "flow".to_owned(), generation: 1 },
            path: FLOW_MANAGEMENT_PATH.to_owned(),
            schema: crate::protocol::SCENE_ACTIVATE_RESPONSE_SCHEMA.to_owned(),
            timestamp: "2026-12-01T18:45:00Z".to_owned(),
            payload: json!({ "ok": true, "id": "scene-evening", "requested": 6, "confirmed": 5, "rejected": 0,
                "unresolved": 0, "no_answer": 1, "not_sent": 0, "no_answer_paths": ["/shelly/kitchen-lamp/switch/0"] }),
            kind: EventKind::Response { correlation_id: "c-scene".to_owned() },
            causality: Causality { trace_id: "t-scene".to_owned(), caused_by: None, hop_count: 1, visited_buses: Vec::new() },
            provenance: Provenance::default(),
            emitter: "/adapters/flow".to_owned(),
            idempotency_key: None,
        })),
    );
}

/// Every scene for what the hub gained.
pub const SCENES: &[HubScene] = &[
    ("hub-helpers-group-not-answering-dark", true, TALL, |s| owner_home(s, true)),
    ("hub-helpers-group-not-answering-light", false, TALL, |s| owner_home(s, false)),
    ("hub-approval-from-routine-dark", true, WIDE, |s| owner_approval(s, true)),
    ("hub-approval-from-routine-light", false, WIDE, |s| owner_approval(s, false)),
    ("hub-approval-from-routine-card-dark", true, WIDE, |s| {
        owner_approval(s, true);
        s.section = Section::Requests;
    }),
    ("narrow-hub-approval-from-routine-dark", true, PHONE, |s| owner_approval(s, true)),
    ("hub-family-waiting-dark", true, WIDE, |s| family_waiting(s, true)),
    ("hub-family-waiting-card-light", false, WIDE, |s| {
        family_waiting(s, false);
        s.section = Section::Requests;
    }),
    ("hub-family-routines-dark", true, WIDE, |s| {
        family(s, true);
        routines_with_runs(s);
    }),
    ("hub-routines-last-run-dark", true, WIDE, |s| {
        start(s, true, "/principals/root");
        routines_with_runs(s);
    }),
    ("hub-routines-last-run-light", false, WIDE, |s| {
        start(s, false, "/principals/root");
        routines_with_runs(s);
    }),
    ("hub-scene-not-answered-dark", true, WIDE, |s| {
        start(s, true, "/principals/root");
        hub_devices(s);
        scene_answer(s);
    }),
    ("hub-activity-home-zone-dark", true, WIDE, |s| {
        start(s, true, "/principals/root");
        hub_devices(s);
        s.section = Section::Timeline;
    }),
];
