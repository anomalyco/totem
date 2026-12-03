//! Deterministic offline preview fixture dataset for headless snapshots and preview mode.
//!
//! Contains zero personal data, zero local paths, and zero real network addresses.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::protocol::{
    Causality, Event, EventKind, Grant, GrantAskPayload, GrantEffect, GrantTarget, Origin,
    Provenance, SafetyClass, SchemaDescriptor, SchemaPattern, ThingId, ThingRecord,
};
use crate::state::{
    ActionKind, AdapterHealthKind, AdapterSummary, DiscoveredBridge, DiscoveryKind, FlowSummary,
    PendingApproval, RoutineSpec, TriggerKind,
};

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
    pub discovered: Vec<DiscoveredBridge>,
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
        reason: "Triggered by an external delivery message — review carefully before allowing"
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
        reason: "Main Door was recently added to Garage — confirm before opening".to_owned(),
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
            headline: "Assistant wants to unlock Front Lock".to_owned(),
            submitting: false,
        },
        PendingApproval {
            ask: garage_ask_payload,
            provenance: Provenance {
                origin: Origin::Adapter,
                tainted_by_external: false,
                llm_derived: false,
            },
            payload: Some(json!({ "position": 1.0 })),
            headline: "Arrival routine wants to open Main Door".to_owned(),
            submitting: false,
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

    let sunset_spec = RoutineSpec {
        trigger_kind: TriggerKind::Sunset,
        sunset_offset_min: 0,
        time_hour: 19,
        time_minute: 30,
        room: "Entry".to_owned(),
        vacant_minutes: 5,
        action_kind: ActionKind::Light,
        target: "Exterior Lights".to_owned(),
        target_path: None,
        turn_on: true,
        brightness_pct: 80,
        notify_message: String::new(),
        then_more: Vec::new(),
        conditions: Vec::new(),
    };
    let exterior_off_spec = RoutineSpec {
        trigger_kind: TriggerKind::TimeOfDay,
        sunset_offset_min: 0,
        time_hour: 22,
        time_minute: 0,
        room: "Entry".to_owned(),
        vacant_minutes: 5,
        action_kind: ActionKind::Light,
        target: "Exterior Lights".to_owned(),
        target_path: None,
        turn_on: false,
        brightness_pct: 80,
        notify_message: String::new(),
        then_more: Vec::new(),
        conditions: Vec::new(),
    };
    let garage_motion_spec = RoutineSpec {
        trigger_kind: TriggerKind::Motion,
        sunset_offset_min: 0,
        time_hour: 22,
        time_minute: 0,
        room: "Garage".to_owned(),
        vacant_minutes: 5,
        action_kind: ActionKind::Light,
        target: "Garage Lights".to_owned(),
        target_path: None,
        turn_on: true,
        brightness_pct: 100,
        notify_message: String::new(),
        then_more: Vec::new(),
        conditions: Vec::new(),
    };
    let garage_vacant_spec = RoutineSpec {
        trigger_kind: TriggerKind::VacantFor,
        sunset_offset_min: 0,
        time_hour: 22,
        time_minute: 0,
        room: "Garage".to_owned(),
        vacant_minutes: 5,
        action_kind: ActionKind::Light,
        target: "Garage Lights".to_owned(),
        target_path: None,
        turn_on: false,
        brightness_pct: 100,
        notify_message: String::new(),
        then_more: Vec::new(),
        conditions: Vec::new(),
    };
    let lock_night_spec = RoutineSpec {
        trigger_kind: TriggerKind::TimeOfDay,
        sunset_offset_min: 0,
        time_hour: 23,
        time_minute: 0,
        room: "Entry".to_owned(),
        vacant_minutes: 10,
        action_kind: ActionKind::Lock,
        target: "Front Lock".to_owned(),
        target_path: Some("/home/entry/front-lock".to_owned()),
        turn_on: true,
        brightness_pct: 100,
        notify_message: String::new(),
        then_more: Vec::new(),
        conditions: Vec::new(),
    };

    let flows = vec![
        FlowSummary {
            id: "flow-exterior-sunset".to_owned(),
            name: "Exterior lights at sunset".to_owned(),
            trigger_summary: sunset_spec.trigger_summary(),
            action_summary: sunset_spec.action_summary(),
            active: true,
            raw_spec: None,
            spec: Some(sunset_spec),
        },
        FlowSummary {
            id: "flow-exterior-off-10pm".to_owned(),
            name: "Exterior lights off at 10 PM".to_owned(),
            trigger_summary: exterior_off_spec.trigger_summary(),
            action_summary: exterior_off_spec.action_summary(),
            active: true,
            raw_spec: None,
            spec: Some(exterior_off_spec),
        },
        FlowSummary {
            id: "flow-garage-motion".to_owned(),
            name: "Garage lights on motion".to_owned(),
            trigger_summary: garage_motion_spec.trigger_summary(),
            action_summary: garage_motion_spec.action_summary(),
            active: true,
            raw_spec: None,
            spec: Some(garage_motion_spec),
        },
        FlowSummary {
            id: "flow-garage-vacant-5m".to_owned(),
            name: "Garage lights off after 5 min vacant".to_owned(),
            trigger_summary: garage_vacant_spec.trigger_summary(),
            action_summary: garage_vacant_spec.action_summary(),
            active: true,
            raw_spec: None,
            spec: Some(garage_vacant_spec),
        },
        FlowSummary {
            id: "flow-front-lock-night".to_owned(),
            name: "Lock front door at 11 PM".to_owned(),
            trigger_summary: lock_night_spec.trigger_summary(),
            action_summary: lock_night_spec.action_summary(),
            active: false,
            raw_spec: None,
            spec: Some(lock_night_spec),
        },
    ];

    let discovered = vec![
        DiscoveredBridge {
            id: "disc-hue".to_owned(),
            kind: DiscoveryKind::PhilipsHue,
            name: "Philips Hue Bridge".to_owned(),
            protocol: "Hue v2 · Local network".to_owned(),
            detail: "Press the link button to pair lights and dimmers locally.".to_owned(),
            adapter_name: "hue-bridge".to_owned(),
            configured: false,
            read_only_mirror: false,
        },
        DiscoveredBridge {
            id: "disc-lutron".to_owned(),
            kind: DiscoveryKind::LutronCaseta,
            name: "Lutron Caséta Smart Bridge".to_owned(),
            protocol: "LEAP · Local network".to_owned(),
            detail: "Pair wall switches, dimmers, and Pico remotes over local TLS.".to_owned(),
            adapter_name: "lutron-leap".to_owned(),
            configured: false,
            read_only_mirror: false,
        },
        DiscoveredBridge {
            id: "disc-homekit".to_owned(),
            kind: DiscoveryKind::HomeKit,
            name: "HomeKit Accessory".to_owned(),
            protocol: "HAP · Local mDNS".to_owned(),
            detail: "Pair a new HomeKit accessory directly with its 8-digit setup code.".to_owned(),
            adapter_name: "homekit-accessory".to_owned(),
            configured: false,
            read_only_mirror: false,
        },
        DiscoveredBridge {
            id: "disc-ha".to_owned(),
            kind: DiscoveryKind::HomeAssistant,
            name: "Home Assistant".to_owned(),
            protocol: "Side-by-side bridge · Local network".to_owned(),
            detail: "Mirror existing devices and states without changing your HA setup.".to_owned(),
            adapter_name: "ha-bridge".to_owned(),
            configured: false,
            read_only_mirror: true,
        },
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
            sandbox: "Egress: none · Storage".to_owned(),
            grants: 1,
            health: AdapterHealthKind::Running,
        },
    ];

    let mut bundle = FixtureBundle {
        schemas,
        things,
        values,
        events,
        approvals,
        grants,
        flows,
        adapters,
        discovered,
    };
    // One of every other device kind, so each Home control can be reviewed in the demo.
    crate::devices::demo::extend(&mut bundle);
    bundle
}
