//! Evidence only. A trace id, shared timestamp or a similar value is not an edge.
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use wrath_adapter_sdk::wrath_core::{Event, EventKind, DEFAULT_HOP_COUNT};

fn node(event: &Event) -> Value {
    json!({"event_id":event.id,"at":event.timestamp,"path":event.path,"schema":event.schema,
        "origin": event.provenance().origin,
        "kind":match event.kind {EventKind::Fact=>"fact", EventKind::Request{..}=>"request",
            EventKind::Response{..}=>"response",EventKind::Rejection{..}=>"rejection"}})
}

pub fn trace(effect: &Event, events: &[Event]) -> Value {
    let by_id: BTreeMap<_, _> = events.iter().map(|e| (e.id, e)).collect();
    let mut seen = BTreeSet::new();
    let mut current = effect;
    let mut chain = Vec::new();
    let mut root = Value::Null;
    while chain.len() <= usize::from(DEFAULT_HOP_COUNT) && seen.insert(current.id) {
        chain.push(node(current));
        let Some(id) = current.causality.caused_by else {
            root = node(current);
            break;
        };
        let Some(parent) = by_id.get(&id) else { break };
        current = parent;
    }
    chain.reverse();
    let mut nearby = vec![];
    if !root.is_null() {
        for event in events {
            if !seen.contains(&event.id)
                && event.timestamp <= effect.timestamp
                && (effect.timestamp - event.timestamp).num_milliseconds() <= 60_000
                && event.causality.caused_by.is_none()
            {
                nearby.push(node(event));
                if nearby.len() == 8 {
                    break;
                }
            }
        }
    }
    json!({"ok":true,"explanation_kind":"why_happened","target":effect.path,
        "occurred_at":effect.timestamp,"effect":node(effect),"history_gap":root.is_null(),
        "root_cause":root,"chain":chain,"coincided_unrelated":nearby})
}
