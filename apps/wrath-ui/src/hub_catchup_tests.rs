//! What the hub says that the app shows in the hub's words: a routine's last run in the
//! routines list.

use serde_json::{Value, json};

use crate::protocol::{
    Causality, Event, EventKind, FLOW_LIST_REQUEST_SCHEMA, FLOW_LIST_RESPONSE_SCHEMA,
    FLOW_MANAGEMENT_PATH, Provenance, ThingId,
};
use crate::state::{ConnectionStatus, Effect, Msg, Section, State, update};

fn connected() -> State {
    State {
        connection: ConnectionStatus::Connected {
            bus_id: "home".to_owned(),
            principal: "/principals/root".to_owned(),
            grant_epoch: 1,
        },
        preview_mode: false,
        ..State::default()
    }
}

fn from_flow(id: &str, schema: &str, kind: EventKind, payload: Value) -> Msg {
    Msg::EventReceived(Box::new(Event {
        id: id.to_owned(),
        thing_id: ThingId { id: "0196a100-0000-7000-8000-0000000000f1".to_owned(), generation: 1 },
        path: FLOW_MANAGEMENT_PATH.to_owned(),
        schema: schema.to_owned(),
        timestamp: "2026-12-06T02:19:10Z".to_owned(),
        payload,
        kind,
        causality: Causality { trace_id: "t".to_owned(), caused_by: None, hop_count: 1, visited_buses: Vec::new() },
        provenance: Provenance::default(),
        emitter: "/adapters/flow".to_owned(),
        idempotency_key: None,
    }))
}

fn flow(id: &str, name: &str) -> Value {
    json!({
        "id": id, "name": name, "enabled": true, "filter_predicates": [],
        "emit_actions": [{ "kind": "emit_request", "target_path": "/helpers/porch", "schema": "switch@1",
                           "deadline_ms": 5000, "payload_override": { "on": true } }],
        "transform": { "kind": "hold", "duration_ms": 1, "retrigger": false,
                       "predicate": { "op": "field_equals", "pointer": "on", "value": true } },
        "trigger_route": { "delivery": { "capacity": 64, "class": "latest" }, "execution_mode": { "mode": "single" },
            "filter": { "include_retained": false, "schema": { "kind": "exact", "value": "switch@1" },
                        "target": { "kind": "exact_path", "value": "/helpers/hall" } } }
    })
}

fn last_run(s: &State, id: &str) -> Option<String> {
    s.flows.iter().find(|f| f.id == id).and_then(|f| f.last_run.as_ref()).map(|run| run.words(s.clock_ms))
}

#[test]
fn a_routines_last_run_is_listed_in_the_hubs_words() {
    let mut s = connected();
    let _ = update(
        &mut s,
        from_flow(
            "list-1",
            FLOW_LIST_RESPONSE_SCHEMA,
            EventKind::Response { correlation_id: "c-1".to_owned() },
            json!({
                "ok": true,
                "flows": [flow("flow-porch", "Porch when hall turns on"), flow("flow-arm", "Arm at night"), flow("flow-new", "New one")],
                "runs": {
                    "flow-porch": { "at": "2026-12-06T02:18:52Z", "outcome": "ran", "summary": "Ran." },
                    "flow-arm": { "at": "2026-12-06T02:18:52Z", "outcome": "failed",
                                  "summary": "Didn't finish: no one allowed the change to Panel in time." }
                }
            }),
        ),
    );
    s.clock_ms = crate::approval_words::timestamp_ms("2026-12-06T02:18:52Z").unwrap();
    assert_eq!(last_run(&s, "flow-porch").as_deref(), Some("Last ran just now"));
    s.clock_ms += 240_000;
    assert_eq!(last_run(&s, "flow-porch").as_deref(), Some("Last ran 4m ago"));
    s.clock_ms += 7_200_000;
    assert_eq!(last_run(&s, "flow-porch").as_deref(), Some("Last ran 2h ago"));
    assert_eq!(last_run(&s, "flow-arm").as_deref(), Some("Didn't finish: no one allowed the change to Panel in time."));
    assert_eq!(last_run(&s, "flow-new").as_deref(), None, "a routine that never ran says nothing");

    // The hub tells a run that did not go as planned as it happens.
    let _ = update(
        &mut s,
        from_flow(
            "run-1",
            "routine.run@1",
            EventKind::Fact,
            json!({ "routine_id": "flow-porch", "routine_name": "Porch when hall turns on", "outcome": "missed",
                    "summary": "Missed: the hub was not running at 7:00 AM.", "at": "2026-12-06T02:20:00Z" }),
        ),
    );
    assert_eq!(last_run(&s, "flow-porch").as_deref(), Some("Missed: the hub was not running at 7:00 AM."));

    // Opening Routines asks the hub again, so a run since then is there.
    let effects = update(&mut s, Msg::SelectSection(Section::Routines));
    assert!(
        effects.iter().any(|e| matches!(e, Effect::SendManagementRequest { body } if body.schema == FLOW_LIST_REQUEST_SCHEMA)),
        "{effects:?}"
    );
}

#[test]
fn a_scene_names_the_devices_that_did_not_answer_or_wait_for_approval() {
    let mut s = connected();
    let mut said = |n: &str, payload: Value| {
        let _ = update(
            &mut s,
            from_flow(n, crate::protocol::SCENE_ACTIVATE_RESPONSE_SCHEMA, EventKind::Response { correlation_id: format!("c-{n}") }, payload),
        );
        s.routines_status.clone().unwrap_or_default()
    };
    assert_eq!(
        said("sc-1", json!({ "ok": true, "id": "scene-1", "requested": 3, "confirmed": 1, "rejected": 0, "unresolved": 0,
            "no_answer": 2, "not_sent": 0, "no_answer_paths": ["/home/kitchen/pendants", "/home/studio/desk-lamp"] })),
        "Scene set, but Pendants and Desk Lamp didn't answer in time, so they may not have changed. Check them on Home."
    );
    assert_eq!(
        said("sc-2", json!({ "ok": true, "id": "scene-1", "requested": 3, "confirmed": 1, "rejected": 1, "unresolved": 0,
            "no_answer": 0, "not_sent": 0, "refused_paths": ["/home/kitchen/pendants"],
            "waiting_approval": 1, "waiting_approval_paths": ["/home/entry/front-lock"] })),
        "Scene set, but Pendants didn't change. Check it on Home. Front Lock waits for approval."
    );
    assert_eq!(
        said("sc-3", json!({ "ok": true, "id": "scene-1", "requested": 2, "confirmed": 1, "rejected": 0, "unresolved": 0,
            "no_answer": 0, "not_sent": 0, "waiting_approval": 1, "waiting_approval_paths": ["/home/entry/front-lock"] })),
        "Scene set: 1 device changed. Front Lock waits for approval."
    );
}

#[test]
fn activity_says_a_number_choice_counter_timer_or_group_the_way_home_does() {
    let fact = |schema: &str, payload: Value| Event {
        id: "ev-helper".to_owned(),
        thing_id: ThingId { id: "0196a100-0000-7000-8000-0000000000f2".to_owned(), generation: 1 },
        path: "/helpers/x".to_owned(),
        schema: schema.to_owned(),
        timestamp: "2026-12-06T02:19:10Z".to_owned(),
        payload,
        kind: EventKind::Fact,
        causality: Causality { trace_id: "t".to_owned(), caused_by: None, hop_count: 1, visited_buses: Vec::new() },
        provenance: Provenance::default(),
        emitter: "/adapters/helpers".to_owned(),
        idempotency_key: None,
    };
    let said = |schema: &str, payload: Value| crate::state::human_event_headline(Default::default(), &fact(schema, payload));
    assert_eq!(said("helper.number@1", json!({ "value": 43.0, "min": 0.0, "max": 100.0, "step": 1.0 })), "43");
    assert_eq!(said("helper.counter@1", json!({ "value": 1, "step": 1 })), "1");
    assert_eq!(said("helper.select@1", json!({ "option": "away", "options": ["home", "away", "night"] })), "Away");
    assert_eq!(
        said("helper.timer@1", json!({ "state": "active", "duration_secs": 600.0, "remaining_secs": 600.0 })),
        "Running, 10 min left"
    );
    assert_eq!(
        said("group.switch@1", json!({ "any_on": true, "all_on": false, "on_count": 1, "member_count": 2, "unknown_count": 0 })),
        "1 of 2 on"
    );
}

#[test]
fn a_screen_reader_hears_a_routines_last_run_with_what_it_does() {
    let mut s = State { section: Section::Routines, ..State::default() };
    let id = s.flows[0].id.clone();
    let name = s.flows[0].name.clone();
    s.flows[0].last_run = Some(crate::state::LastRun::Message("Didn't finish: no one allowed the change to Front Lock in time.".to_owned()));
    let mut rt = rune::Runtime::new(s, crate::view::view, (1280.0, 800.0), rune::Env::new(true, 2.0));
    rt.frame(0.0);
    let nodes: Vec<Value> = serde_json::from_str(&rt.a11y_json()).expect("a11y tree");
    let edit = nodes
        .iter()
        .find(|n| n["k"] == "button" && n["t"] == format!("Edit {name}").as_str())
        .unwrap_or_else(|| panic!("no Edit button for {id}"));
    let described = edit["d"].as_str().unwrap_or_default();
    assert!(described.ends_with(". Didn't finish: no one allowed the change to Front Lock in time."), "{described}");
}
