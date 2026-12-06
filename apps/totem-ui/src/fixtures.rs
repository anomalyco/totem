//! The demo home: deterministic sample data for headless snapshots and "Explore a demo home".
//!
//! Contains zero personal data, zero local paths, and zero real network addresses.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::protocol::{
    Causality, Event, EventKind, Grant, GrantAskPayload, GrantEffect, GrantTarget, Origin,
    Provenance, SafetyClass, SchemaDescriptor, SchemaPattern, ThingId, ThingRecord,
};
use crate::state::{
    ActionKind, AdapterHealthKind, AdapterSummary, FlowSummary, PendingApproval, RoutineAction,
    RoutineCondition, RoutineSpec, TriggerKind,
};

/// The demo home's "now": a few minutes before its two approvals expire.
pub const DEMO_NOW: &str = "2026-12-01T18:45:00Z";

/// Structured bundle returned by [`build_preview_bundle`].
pub struct FixtureBundle {
    pub schemas: BTreeMap<String, SchemaDescriptor>,
    pub things: Vec<ThingRecord>,
    pub values: BTreeMap<(String, String), Value>,
    pub events: Vec<Event>,
    pub approvals: Vec<PendingApproval>,
    pub grants: Vec<Grant>,
    pub flows: Vec<FlowSummary>,
    pub adapters: Vec<AdapterSummary>,
}

pub fn build_preview_bundle() -> FixtureBundle {
    let schema_list = vec![
        SchemaDescriptor {
            name: "switch@1".to_owned(),
            retained: true,
            ephemeral: false,
            safety: SafetyClass::Standard,
            json_schema: json!({ "type": "object", "required": ["on"] }),
            description: "Binary power state and actuation".to_owned(),
        },
        SchemaDescriptor {
            name: "brightness@1".to_owned(),
            retained: true,
            ephemeral: false,
            safety: SafetyClass::Standard,
            json_schema: json!({ "type": "object", "required": ["level"] }),
            description: "Normalized luminance in [0.0, 1.0]".to_owned(),
        },
        SchemaDescriptor {
            name: "thermostat@1".to_owned(),
            retained: true,
            ephemeral: false,
            safety: SafetyClass::Standard,
            json_schema: json!({ "type": "object" }),
            description: "Climate mode and Celsius setpoint".to_owned(),
        },
        SchemaDescriptor {
            name: "temperature@1".to_owned(),
            retained: true,
            ephemeral: false,
            safety: SafetyClass::Standard,
            json_schema: json!({ "type": "object", "required": ["celsius"] }),
            description: "Temperature reading in Celsius".to_owned(),
        },
        SchemaDescriptor {
            name: "humidity@1".to_owned(),
            retained: true,
            ephemeral: false,
            safety: SafetyClass::Standard,
            json_schema: json!({ "type": "object", "required": ["percent"] }),
            description: "Relative humidity in percent".to_owned(),
        },
        SchemaDescriptor {
            name: "motion@1".to_owned(),
            retained: true,
            ephemeral: false,
            safety: SafetyClass::Standard,
            json_schema: json!({ "type": "object", "required": ["detected"] }),
            description: "Motion detection".to_owned(),
        },
        SchemaDescriptor {
            name: "contact@1".to_owned(),
            retained: true,
            ephemeral: false,
            safety: SafetyClass::Standard,
            json_schema: json!({ "type": "object", "required": ["open"] }),
            description: "Door/window contact sensor".to_owned(),
        },
        SchemaDescriptor {
            name: "lock@1".to_owned(),
            retained: true,
            ephemeral: false,
            safety: SafetyClass::Critical,
            json_schema: json!({ "type": "object", "required": ["locked"] }),
            description: "Physical lock mechanism".to_owned(),
        },
        SchemaDescriptor {
            name: "cover@1".to_owned(),
            retained: true,
            ephemeral: false,
            safety: SafetyClass::Critical,
            json_schema: json!({ "type": "object", "required": ["position"] }),
            description: "Motorized door or cover".to_owned(),
        },
    ];
    let schemas: BTreeMap<String, SchemaDescriptor> = schema_list
        .into_iter()
        .map(|s| (s.name.clone(), s))
        .collect();

    let mk_thing = |suffix: u32,
                    path: &str,
                    emitted: &[&str],
                    accepted: &[&str],
                    owner: &str| ThingRecord {
        thing_id: ThingId {
            id: format!("0196a100-0000-7000-8000-00000000{suffix:04x}"),
            generation: 1,
        },
        primary_path: path.to_owned(),
        aliases: Vec::new(),
        schemas_emitted: emitted.iter().map(|s| (*s).to_owned()).collect(),
        schemas_accepted: accepted.iter().map(|s| (*s).to_owned()).collect(),
        owner: Some(owner.to_owned()),
        created_at: "2026-12-01T08:00:00Z".to_owned(),
        mount_timestamps: BTreeMap::new(),
    };

    let things = vec![
        mk_thing(
            1,
            "/home/living/ceiling",
            &["switch@1", "brightness@1"],
            &["switch@1", "brightness@1"],
            "/adapters/homekit-controller",
        ),
        mk_thing(
            2,
            "/home/living/thermostat",
            &["thermostat@1"],
            &["thermostat@1"],
            "/adapters/homekit-controller",
        ),
        mk_thing(
            3,
            "/home/living/ambient",
            &["temperature@1", "humidity@1"],
            &[],
            "/adapters/homekit-controller",
        ),
        mk_thing(
            4,
            "/home/entry/front-lock",
            &["lock@1"],
            &["lock@1"],
            "/adapters/homekit-controller",
        ),
        mk_thing(
            5,
            "/home/entry/front-door",
            &["contact@1"],
            &[],
            "/adapters/homekit-controller",
        ),
        mk_thing(
            6,
            "/home/kitchen/pendants",
            &["switch@1", "brightness@1"],
            &["switch@1", "brightness@1"],
            "/adapters/homekit-controller",
        ),
        mk_thing(
            7,
            "/home/kitchen/counter",
            &["switch@1"],
            &["switch@1"],
            "/adapters/homekit-controller",
        ),
        mk_thing(
            8,
            "/home/garage/main-door",
            &["cover@1"],
            &["cover@1"],
            "/adapters/homekit-controller",
        ),
        mk_thing(
            9,
            "/home/studio/desk-lamp",
            &["switch@1", "brightness@1"],
            &["switch@1", "brightness@1"],
            "/adapters/homekit-controller",
        ),
        mk_thing(
            10,
            "/home/studio/motion",
            &["motion@1"],
            &[],
            "/adapters/homekit-controller",
        ),
        // Sunrise and sunset, which the demo's sunset routines run from.
        mk_thing(
            11,
            "/astronomy/sun",
            &["sun@1", "sun.transition@1"],
            &[],
            "/adapters/sun",
        ),
    ];

    let mut values = BTreeMap::new();
    values.insert(
        ("/home/living/ceiling".to_owned(), "switch@1".to_owned()),
        json!({ "on": true }),
    );
    values.insert(
        ("/home/living/ceiling".to_owned(), "brightness@1".to_owned()),
        json!({ "level": 0.72 }),
    );
    values.insert(
        (
            "/home/living/thermostat".to_owned(),
            "thermostat@1".to_owned(),
        ),
        json!({ "mode": "heat", "target_celsius": 21.5, "current_celsius": 21.2 }),
    );
    values.insert(
        ("/home/living/ambient".to_owned(), "temperature@1".to_owned()),
        json!({ "celsius": 21.2 }),
    );
    values.insert(
        ("/home/living/ambient".to_owned(), "humidity@1".to_owned()),
        json!({ "percent": 46.0 }),
    );
    values.insert(
        ("/home/entry/front-lock".to_owned(), "lock@1".to_owned()),
        json!({ "locked": true, "state": 1 }),
    );
    values.insert(
        ("/home/entry/front-door".to_owned(), "contact@1".to_owned()),
        json!({ "contact": true, "open": false }),
    );
    values.insert(
        ("/home/kitchen/pendants".to_owned(), "switch@1".to_owned()),
        json!({ "on": true }),
    );
    values.insert(
        (
            "/home/kitchen/pendants".to_owned(),
            "brightness@1".to_owned(),
        ),
        json!({ "level": 0.55 }),
    );
    values.insert(
        ("/home/kitchen/counter".to_owned(), "switch@1".to_owned()),
        json!({ "on": false }),
    );
    values.insert(
        ("/home/garage/main-door".to_owned(), "cover@1".to_owned()),
        json!({ "position": 0.0, "state": "closed" }),
    );
    values.insert(
        ("/home/studio/desk-lamp".to_owned(), "switch@1".to_owned()),
        json!({ "on": true }),
    );
    values.insert(
        (
            "/home/studio/desk-lamp".to_owned(),
            "brightness@1".to_owned(),
        ),
        json!({ "level": 0.85 }),
    );
    values.insert(
        ("/home/studio/motion".to_owned(), "motion@1".to_owned()),
        json!({ "detected": false }),
    );

    let trace_motion = "0196a1c0-1100-7000-8000-0000000010a1".to_owned();
    let trace_climate = "0196a1c0-2200-7000-8000-0000000020b2".to_owned();
    let trace_ask_lock = "0196a1c0-9900-7000-8000-0000000090c1".to_owned();
    let trace_ask_garage = "0196a1c0-9900-7000-8000-0000000090d2".to_owned();

    let ev_motion_root = "0196a1c1-0001-7000-8000-00000000a001".to_owned();
    let ev_motion_req = "0196a1c1-0002-7000-8000-00000000a002".to_owned();
    let ev_motion_resp = "0196a1c1-0003-7000-8000-00000000a003".to_owned();

    let ev_webhook_root = "0196a1c2-0001-7000-8000-00000000b010".to_owned();
    let ev_agent_lock_req = "0196a1c2-0002-7000-8000-00000000b011".to_owned();
    let ev_lock_ask = "0196a1c2-0003-7000-8000-00000000b012".to_owned();

    let ev_presence_root = "0196a1c3-0001-7000-8000-00000000c020".to_owned();
    let ev_garage_req = "0196a1c3-0002-7000-8000-00000000c021".to_owned();
    let ev_garage_ask = "0196a1c3-0003-7000-8000-00000000c022".to_owned();

    let lock_payload_hash =
        "7f9c2a1b84d06e3f9a12c8e74b5d1029a6f4e3c28d7b1e5a9c0f2d4b8e408d31".to_owned();
    let garage_payload_hash =
        "3c8a19f0b2417e6d5a90f3c1e7b248d9a15c6e0f8b2d4a7c9e1f3b5d6a204e18".to_owned();

    let lock_ask_payload = GrantAskPayload {
        approval_id: "0196a1d0-0001-7000-8000-000000000a01".to_owned(),
        correlation_id: "0196a1e0-0001-7000-8000-000000000c01".to_owned(),
        payload_hash: lock_payload_hash,
        expires_at: "2026-12-01T18:49:20Z".to_owned(),
        principal: "/principals/home-agent".to_owned(),
        thing_id: things[3].thing_id.clone(),
        path: "/home/entry/front-lock".to_owned(),
        schema: "lock@1".to_owned(),
        request_event_id: ev_agent_lock_req.clone(),
        reason: "Started by an outside delivery message. Check it before you allow it."
            .to_owned(),
    };

    let garage_ask_payload = GrantAskPayload {
        approval_id: "0196a1d0-0002-7000-8000-000000000a02".to_owned(),
        correlation_id: "0196a1e0-0002-7000-8000-000000000c02".to_owned(),
        payload_hash: garage_payload_hash,
        expires_at: "2026-12-01T18:54:44Z".to_owned(),
        principal: "/adapters/flow-engine".to_owned(),
        thing_id: things[7].thing_id.clone(),
        path: "/home/garage/main-door".to_owned(),
        schema: "cover@1".to_owned(),
        request_event_id: ev_garage_req.clone(),
        reason: "Main Door was added to Garage recently, so opening it needs your approval.".to_owned(),
    };

    let events = vec![
        Event {
            id: "0196a1c0-0001-7000-8000-00000000d001".to_owned(),
            thing_id: things[2].thing_id.clone(),
            path: "/home/living/ambient".to_owned(),
            schema: "temperature@1".to_owned(),
            timestamp: "2026-12-01T18:41:12Z".to_owned(),
            payload: json!({ "celsius": 21.2 }),
            kind: EventKind::Fact,
            causality: Causality {
                trace_id: trace_climate.clone(),
                caused_by: None,
                hop_count: 16,
                visited_buses: vec!["totem-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            emitter: "/adapters/homekit-controller".to_owned(),
            idempotency_key: None,
        },
        Event {
            id: "0196a1c0-0002-7000-8000-00000000d002".to_owned(),
            thing_id: things[1].thing_id.clone(),
            path: "/home/living/thermostat".to_owned(),
            schema: "thermostat@1".to_owned(),
            timestamp: "2026-12-01T18:41:14Z".to_owned(),
            payload: json!({ "mode": "heat", "target_celsius": 21.5, "current_celsius": 21.2 }),
            kind: EventKind::Fact,
            causality: Causality {
                trace_id: trace_climate,
                caused_by: Some("0196a1c0-0001-7000-8000-00000000d001".to_owned()),
                hop_count: 15,
                visited_buses: vec!["totem-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            emitter: "/adapters/homekit-controller".to_owned(),
            idempotency_key: None,
        },
        Event {
            id: ev_motion_root.clone(),
            thing_id: things[9].thing_id.clone(),
            path: "/home/studio/motion".to_owned(),
            schema: "motion@1".to_owned(),
            timestamp: "2026-12-01T18:42:05Z".to_owned(),
            payload: json!({ "detected": true }),
            kind: EventKind::Fact,
            causality: Causality {
                trace_id: trace_motion.clone(),
                caused_by: None,
                hop_count: 16,
                visited_buses: vec!["totem-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            emitter: "/adapters/homekit-controller".to_owned(),
            idempotency_key: None,
        },
        Event {
            id: ev_motion_req.clone(),
            thing_id: things[0].thing_id.clone(),
            path: "/home/living/ceiling".to_owned(),
            schema: "switch@1".to_owned(),
            timestamp: "2026-12-01T18:42:05Z".to_owned(),
            payload: json!({ "on": true }),
            kind: EventKind::Request {
                correlation_id: "0196a1e0-0009-7000-8000-000000000c09".to_owned(),
                deadline_ms: 5_000,
            },
            causality: Causality {
                trace_id: trace_motion.clone(),
                caused_by: Some(ev_motion_root),
                hop_count: 15,
                visited_buses: vec!["totem-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            emitter: "/adapters/flow-engine".to_owned(),
            idempotency_key: None,
        },
        Event {
            id: ev_motion_resp,
            thing_id: things[0].thing_id.clone(),
            path: "/home/living/ceiling".to_owned(),
            schema: "switch@1".to_owned(),
            timestamp: "2026-12-01T18:42:06Z".to_owned(),
            payload: json!({ "on": true }),
            kind: EventKind::Response {
                correlation_id: "0196a1e0-0009-7000-8000-000000000c09".to_owned(),
            },
            causality: Causality {
                trace_id: trace_motion,
                caused_by: Some(ev_motion_req),
                hop_count: 14,
                visited_buses: vec!["totem-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            emitter: "/adapters/homekit-controller".to_owned(),
            idempotency_key: None,
        },
        Event {
            id: "0196a1c1-0004-7000-8000-00000000e004".to_owned(),
            thing_id: things[5].thing_id.clone(),
            path: "/home/kitchen/pendants".to_owned(),
            schema: "brightness@1".to_owned(),
            timestamp: "2026-12-01T18:43:20Z".to_owned(),
            payload: json!({ "level": 0.55 }),
            kind: EventKind::Request {
                correlation_id: "0196a1e0-0010-7000-8000-000000000c10".to_owned(),
                deadline_ms: 5_000,
            },
            causality: Causality {
                trace_id: "0196a1c0-3300-7000-8000-0000000030e3".to_owned(),
                caused_by: None,
                hop_count: 16,
                visited_buses: vec!["totem-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Human,
                tainted_by_external: false,
                llm_derived: false,
            },
            emitter: "/principals/root".to_owned(),
            idempotency_key: None,
        },
        Event {
            id: ev_presence_root.clone(),
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-0000000000b1".to_owned(),
                generation: 1,
            },
            path: "/home/entry/presence".to_owned(),
            schema: "occupancy@1".to_owned(),
            timestamp: "2026-12-01T18:44:10Z".to_owned(),
            payload: json!({ "occupied": true, "zone": "driveway" }),
            kind: EventKind::Fact,
            causality: Causality {
                trace_id: trace_ask_garage.clone(),
                caused_by: None,
                hop_count: 16,
                visited_buses: vec!["totem-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            emitter: "/adapters/presence".to_owned(),
            idempotency_key: None,
        },
        Event {
            id: ev_garage_req.clone(),
            thing_id: things[7].thing_id.clone(),
            path: "/home/garage/main-door".to_owned(),
            schema: "cover@1".to_owned(),
            timestamp: "2026-12-01T18:44:10Z".to_owned(),
            payload: json!({ "position": 1.0 }),
            kind: EventKind::Request {
                correlation_id: garage_ask_payload.correlation_id.clone(),
                deadline_ms: 10_000,
            },
            causality: Causality {
                trace_id: trace_ask_garage.clone(),
                caused_by: Some(ev_presence_root),
                hop_count: 15,
                visited_buses: vec!["totem-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            emitter: "/adapters/flow-engine".to_owned(),
            idempotency_key: None,
        },
        Event {
            id: ev_garage_ask,
            thing_id: things[7].thing_id.clone(),
            path: "/home/garage/main-door".to_owned(),
            schema: "grant.ask@1".to_owned(),
            timestamp: "2026-12-01T18:44:10Z".to_owned(),
            payload: serde_json::to_value(&garage_ask_payload).unwrap_or_default(),
            kind: EventKind::Fact,
            causality: Causality {
                trace_id: trace_ask_garage,
                caused_by: Some(ev_garage_req),
                hop_count: 14,
                visited_buses: vec!["totem-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            emitter: "/system/bus".to_owned(),
            idempotency_key: None,
        },
        Event {
            id: ev_webhook_root.clone(),
            thing_id: ThingId {
                id: "0196a100-0000-7000-8000-0000000000f0".to_owned(),
                generation: 1,
            },
            path: "/net/webhook/delivery".to_owned(),
            schema: "webhook.inbound@1".to_owned(),
            timestamp: "2026-12-01T18:45:01Z".to_owned(),
            payload: json!({
                "source": "parcel-carrier",
                "note": "Courier at front gate"
            }),
            kind: EventKind::Fact,
            causality: Causality {
                trace_id: trace_ask_lock.clone(),
                caused_by: None,
                hop_count: 16,
                visited_buses: vec!["totem-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::ExternalUntrusted,
                tainted_by_external: true,
                llm_derived: false,
            },
            emitter: "/adapters/http-webhook".to_owned(),
            idempotency_key: None,
        },
        Event {
            id: ev_agent_lock_req.clone(),
            thing_id: things[3].thing_id.clone(),
            path: "/home/entry/front-lock".to_owned(),
            schema: "lock@1".to_owned(),
            timestamp: "2026-12-01T18:45:02Z".to_owned(),
            payload: json!({ "locked": false }),
            kind: EventKind::Request {
                correlation_id: lock_ask_payload.correlation_id.clone(),
                deadline_ms: 15_000,
            },
            causality: Causality {
                trace_id: trace_ask_lock.clone(),
                caused_by: Some(ev_webhook_root),
                hop_count: 15,
                visited_buses: vec!["totem-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::LlmDerived,
                tainted_by_external: true,
                llm_derived: true,
            },
            emitter: "/principals/home-agent".to_owned(),
            idempotency_key: None,
        },
        Event {
            id: ev_lock_ask,
            thing_id: things[3].thing_id.clone(),
            path: "/home/entry/front-lock".to_owned(),
            schema: "grant.ask@1".to_owned(),
            timestamp: "2026-12-01T18:45:02Z".to_owned(),
            payload: serde_json::to_value(&lock_ask_payload).unwrap_or_default(),
            kind: EventKind::Fact,
            causality: Causality {
                trace_id: trace_ask_lock,
                caused_by: Some(ev_agent_lock_req),
                hop_count: 14,
                visited_buses: vec!["totem-local".to_owned()],
            },
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: true,
                llm_derived: true,
            },
            emitter: "/system/bus".to_owned(),
            idempotency_key: None,
        },
    ];

    let approvals = vec![
        PendingApproval {
            ask: lock_ask_payload,
            provenance: Provenance {
                origin: Origin::LlmDerived,
                tainted_by_external: true,
                llm_derived: true,
            },
            payload: Some(json!({ "locked": false })),
            change: Some("Unlock".to_owned()),
            headline: "Assistant wants to unlock Front Lock".to_owned(),
            submitting: false,
            expires_ms: crate::approval_words::timestamp_ms("2026-12-01T18:49:20Z"),
            asked_by_me: false,
        },
        PendingApproval {
            ask: garage_ask_payload,
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            payload: Some(json!({ "position": 1.0 })),
            change: Some("Open".to_owned()),
            headline: "Arrival routine wants to open Main Door".to_owned(),
            submitting: false,
            expires_ms: crate::approval_words::timestamp_ms("2026-12-01T18:54:44Z"),
            asked_by_me: false,
        },
    ];

    let grants = vec![
        Grant {
            id: "0196a101-0001-7000-8000-000000000001".to_owned(),
            principal: "/principals/root".to_owned(),
            action: "request".to_owned(),
            target: GrantTarget::PathGlob("/**".to_owned()),
            schema: SchemaPattern::Any,
            effect: GrantEffect::Allow,
            created_at: "2026-12-01T08:00:00Z".to_owned(),
            issued_by: "/principals/root".to_owned(),
        },
        Grant {
            id: "0196a101-0002-7000-8000-000000000002".to_owned(),
            principal: "/principals/home-agent".to_owned(),
            action: "request".to_owned(),
            target: GrantTarget::ExactPath("/home/entry/front-lock".to_owned()),
            schema: SchemaPattern::Exact("lock@1".to_owned()),
            effect: GrantEffect::Ask,
            created_at: "2026-12-01T08:00:00Z".to_owned(),
            issued_by: "/principals/root".to_owned(),
        },
    ];

    // Every sample routine acts on a device the demo home really has, so each one opens, saves
    // and runs like a routine on a real hub would.
    let patio = |turn_on: bool| {
        let mut action = RoutineAction::at_path(
            ActionKind::Light,
            "Garden Patio Lights",
            "/home/garden/patio-lights",
        );
        action.turn_on = turn_on;
        action.brightness_pct = 100;
        action
    };
    let routine = |trigger_kind: TriggerKind, actions: Vec<RoutineAction>| {
        let mut spec = RoutineSpec {
            trigger_kind,
            room: "Studio".to_owned(),
            ..RoutineSpec::default()
        };
        spec.set_actions(actions);
        spec
    };

    let sunset_spec = routine(TriggerKind::Sunset, vec![patio(true)]);
    let mut patio_off_spec = routine(TriggerKind::TimeOfDay, vec![patio(false)]);
    patio_off_spec.time_hour = 23;
    let mut studio_lamp = RoutineAction::at_path(ActionKind::Light, "Studio Desk Lamp", "/home/studio/desk-lamp");
    studio_lamp.brightness_pct = 80;
    let studio_motion_spec = routine(TriggerKind::Motion, vec![studio_lamp]);
    let mut door_spec = routine(
        TriggerKind::Device,
        vec![patio(true), RoutineAction::wait(300), patio(false)],
    );
    door_spec.subject = Some(crate::routine_model::TriggerSubject {
        path: "/home/entry/front-door".to_owned(),
        label: "Entry Front Door".to_owned(),
        change: crate::routine_model::DeviceChange::Opens,
    });
    door_spec.conditions.push(RoutineCondition::TimeWindow {
        from_hour: 19,
        from_minute: 0,
        to_hour: 6,
        to_minute: 0,
    });
    let mut washer_off = RoutineAction::at_path(ActionKind::Light, "Laundry Washer", "/home/laundry/washer");
    washer_off.turn_on = false;
    let mut leak_spec = routine(TriggerKind::Device, vec![washer_off]);
    leak_spec.subject = Some(crate::routine_model::TriggerSubject {
        path: "/home/laundry/sink-leak".to_owned(),
        label: "Laundry Sink Leak".to_owned(),
        change: crate::routine_model::DeviceChange::Leak,
    });
    let mut warm_spec = routine(
        TriggerKind::TimeOfDay,
        vec![RoutineAction::device_request(
            "Living Thermostat",
            "/home/living/thermostat",
            crate::routine_model::ActionRequest {
                schema: "thermostat@1".to_owned(),
                payload: json!({ "mode": "heat" }),
            },
        )],
    );
    warm_spec.time_hour = 6;
    warm_spec.time_minute = 30;
    let lock_night_spec = {
        let mut spec = routine(
            TriggerKind::TimeOfDay,
            vec![RoutineAction::at_path(ActionKind::Lock, "Front Lock", "/home/entry/front-lock")],
        );
        spec.time_hour = 23;
        spec
    };

    // Weekdays at 6:45 AM, while it's still dark: the hallway light at half.
    let mut wake_spec = {
        let mut light = RoutineAction::at_path(ActionKind::Light, "Living Ceiling", "/home/living/ceiling");
        light.brightness_pct = 50;
        routine(TriggerKind::TimeOfDay, vec![light])
    };
    wake_spec.time_hour = 6;
    wake_spec.time_minute = 45;
    wake_spec.days = crate::routine_model::WEEKDAYS;
    wake_spec.conditions.push(RoutineCondition::AfterSunset);
    // Half an hour before sunset at weekends, only if someone's home: the patio lights.
    let mut weekend_spec = routine(TriggerKind::Sunset, vec![patio(true)]);
    weekend_spec.sunset_offset_min = -30;
    weekend_spec.days = crate::routine_model::WEEKENDS;
    weekend_spec.conditions.push(RoutineCondition::DeviceState {
        target: "/home/entry/front-lock".to_owned(),
        schema: "lock@1".to_owned(),
        field: "locked".to_owned(),
        value: json!(false),
    });

    let sample = |id: &str, name: &str, active: bool, spec: RoutineSpec| FlowSummary {
        id: id.to_owned(),
        name: name.to_owned(),
        trigger_summary: spec.trigger_summary(),
        action_summary: spec.action_summary(),
        active,
        raw_spec: None,
        spec: Some(spec),
        last_run: None,
    };
    let flows = vec![
        sample("flow-patio-sunset", "Patio lights at sunset", true, sunset_spec),
        sample("flow-patio-off-11pm", "Patio lights off at 11 PM", true, patio_off_spec),
        sample("flow-studio-motion", "Studio lamp on motion", true, studio_motion_spec),
        sample("flow-front-door-night", "Light the way in after dark", true, door_spec),
        sample("flow-laundry-leak", "Stop the washer if there's a leak", true, leak_spec),
        sample("flow-morning-heat", "Warm the living room at 6:30 AM", true, warm_spec),
        sample("flow-front-lock-night", "Lock the front door at 11 PM", false, lock_night_spec),
        sample("flow-weekday-wake", "Weekday wake-up light", true, wake_spec),
        sample("flow-weekend-patio", "Patio lights before sunset at weekends", true, weekend_spec),
    ];

    let adapters = vec![
        AdapterSummary {
            name: "homekit-controller".to_owned(),
            principal: "/adapters/homekit-controller".to_owned(),
            mounted_paths: 10,
            sandbox: "Local network only".to_owned(),
            grants: 4,
            health: AdapterHealthKind::Running,
        },
        AdapterSummary {
            name: "flow-engine".to_owned(),
            principal: "/adapters/flow-engine".to_owned(),
            mounted_paths: 0,
            sandbox: "Egress: none".to_owned(),
            grants: 5,
            health: AdapterHealthKind::Running,
        },
        AdapterSummary {
            name: "http-server".to_owned(),
            principal: "/adapters/http-server".to_owned(),
            mounted_paths: 0,
            sandbox: "Loopback only".to_owned(),
            grants: 2,
            health: AdapterHealthKind::Running,
        },
        AdapterSummary {
            name: "recorder".to_owned(),
            principal: "/adapters/recorder".to_owned(),
            mounted_paths: 0,
            sandbox: "No network, storage only".to_owned(),
            grants: 1,
            health: AdapterHealthKind::Running,
        },
    ];

    values.extend(demo_integrations());

    let mut bundle = FixtureBundle {
        schemas,
        things,
        values,
        events,
        approvals,
        grants,
        flows,
        adapters,
    };
    // One of every other device kind, so each Home control can be reviewed in the demo.
    crate::devices::demo::extend(&mut bundle);
    add_two_cameras(&mut bundle);
    bundle
}

/// Paths of the demo's two cameras from the camera integration, each with its own name and
/// sign-in; the garden one has stopped answering.
pub const PORCH_CAMERA: &str = "/cameras/porch";
pub const GARDEN_CAMERA: &str = "/cameras/garden";

/// Two cameras the way the camera integration lists them: each its own device (and its own
/// part of the hub), directly under the integration, so in no room until the person moves it.
/// One answers; the other has stopped, while the first carries on.
fn add_two_cameras(bundle: &mut FixtureBundle) {
    let first = bundle.things.len() as u32 + 200;
    let cameras = [
        (PORCH_CAMERA, "camera-porch", json!({ "status": "up" })),
        (GARDEN_CAMERA, "camera-garden", json!({ "status": "down", "reason": "the device could not be reached" })),
    ];
    for (i, (path, part, availability)) in cameras.into_iter().enumerate() {
        bundle.things.push(ThingRecord {
            thing_id: ThingId {
                id: format!("0196a100-0000-7000-8000-00000000{:04x}", first + i as u32),
                generation: 1,
            },
            primary_path: path.to_owned(),
            aliases: Vec::new(),
            schemas_emitted: ["camera.info@1", "availability@1", "motion@1", "detection@1", "camera.stream.offer@1"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            schemas_accepted: vec!["camera.stream.request@1".to_owned()],
            owner: Some(format!("/adapters/{part}")),
            created_at: "2026-12-01T08:00:00Z".to_owned(),
            mount_timestamps: BTreeMap::new(),
        });
        bundle.values.insert(
            (path.to_owned(), "camera.info@1".to_owned()),
            json!({
                "resolution": { "width": 1920, "height": 1080 }, "codecs": ["h264"],
                "ptz": false, "two_way_audio": false, "backend": "onvif",
                "observed_at": "2026-12-01T18:40:00Z"
            }),
        );
        bundle.values.insert((path.to_owned(), "availability@1".to_owned()), availability);
    }
}

/// Integration status facts for the demo home, shaped exactly like the hub's retained
/// `integration.status@1` facts so Settings reads them through the same path.
fn demo_integrations() -> Vec<((String, String), Value)> {
    use crate::integrations::{INTEGRATION_PATH_PREFIX, INTEGRATION_STATUS_SCHEMA};
    [
        json!({ "id": "homekit", "name": "Apple Home", "state": "running" }),
        json!({ "id": "weather", "name": "Weather", "state": "running" }),
        json!({
            "id": "hue", "name": "Philips Hue", "state": "failed",
            "message": "Could not reach the bridge at 192.0.2.10"
        }),
        // Two cameras, one of which has stopped answering: the other carries on.
        json!({
            "id": "camera", "name": "Cameras", "state": "running",
            "message": "1 of 2 devices is not answering: the device could not be reached"
        }),
    ]
    .into_iter()
    .map(|payload| {
        let id = payload["id"].as_str().unwrap_or_default().to_owned();
        (
            (
                format!("{INTEGRATION_PATH_PREFIX}{id}"),
                INTEGRATION_STATUS_SCHEMA.to_owned(),
            ),
            payload,
        )
    })
    .collect()
}
