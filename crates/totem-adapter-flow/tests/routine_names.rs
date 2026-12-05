//! A routine keeps the name a person gave it ("Anna's lamp"), and a routine saved before names
//! were stored still reads.

use serde_json::{Value, json};
use totem_adapter_flow::FlowSpec;

fn routine(name: Option<&str>) -> Value {
    let mut spec = json!({
        "id": "flow-anna-s-lamp",
        "enabled": true,
        "trigger_route": {
            "filter": {
                "target": { "kind": "exact_path", "value": "/astronomy/sun" },
                "schema": { "kind": "exact", "value": "sun.transition@1" },
                "include_retained": false
            },
            "delivery": { "class": "latest", "capacity": 64 },
            "execution_mode": { "mode": "single" }
        },
        "filter_predicates": [{ "op": "field_equals", "pointer": "transition", "value": "sunset" }],
        "transform": { "kind": "identity" },
        "emit_actions": [{
            "kind": "emit_request",
            "target_path": "/helpers/anna-lamp",
            "schema": "switch@1",
            "deadline_ms": 5000,
            "payload_override": { "on": true }
        }]
    });
    if let Some(name) = name {
        spec["name"] = json!(name);
    }
    spec
}

#[test]
fn a_routine_keeps_the_name_it_was_saved_with() {
    let spec: FlowSpec = serde_json::from_value(routine(Some("Anna's lamp"))).expect("a routine");
    assert!(spec.validate().is_ok());
    // What the engine stores and lists is what it read.
    let stored = serde_json::to_value(&spec).expect("stored");
    assert_eq!(stored["name"], "Anna's lamp");
    let again: FlowSpec = serde_json::from_value(stored).expect("read back");
    assert_eq!(again, spec);
}

#[test]
fn a_routine_saved_before_names_were_stored_still_reads() {
    let spec: FlowSpec = serde_json::from_value(routine(None)).expect("an old routine");
    assert!(spec.validate().is_ok());
    let stored = serde_json::to_value(&spec).expect("stored");
    assert!(stored.get("name").is_none(), "no name is made up: {stored}");
}

#[test]
fn a_blank_or_overlong_name_is_refused() {
    for name in ["   ".to_owned(), "x".repeat(81), "line\nbreak".to_owned()] {
        let spec: FlowSpec = serde_json::from_value(routine(Some(&name))).expect("parses");
        assert!(spec.validate().is_err(), "{name:?}");
    }
}
