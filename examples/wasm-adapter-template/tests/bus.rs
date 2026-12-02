//! End-to-end proof of the pure core on a real Totem bus.
//!
//! `tests/pure.rs` checks `step` as a function. This file checks the other half of the
//! contract: that a real `totem-core` bus, a real supervisor and a real route turn routed
//! `template.input@1` events into causally linked `template.output@1` facts. The bus is not
//! mocked — `TestHarness` boots the hardened bus — but the grants are not the shipped ones:
//! `ReducerBindings` synthesises a receive grant and an output schema for this test. That the
//! shipped `manifest.json` and `package.json` declare the same schemas, the same emit path
//! and a grant that covers them is proven separately, in `tests/manifest.rs`.
//!
//! The owned prefix is `/template` rather than the manifest's `/adapters/template`: the
//! interpreter refuses to hand an adapter a subtree under the reserved `/adapters` root.
//! The principal is derived from the adapter name and is `/adapters/template` either way.
//!
//! The pure core is included by path rather than linked as a crate: the library is a
//! `cdylib` only (see the comment next to `crate-type` in `Cargo.toml`), which is what
//! keeps the Wasm component free of `wasi:clocks/wall-clock`.

#[path = "../src/lib.rs"]
#[allow(dead_code)]
mod adapter;

use std::sync::Arc;
use std::time::Duration;

use adapter::{step as pure_step, Input, Output, Tally, INPUT_SCHEMA, OUTPUT_SCHEMA};
use serde_json::json;
use totem_adapter_sdk::totem_core::{
    Adapter, Event, GrantTarget, PathGlob, Schema, SchemaName, SchemaPattern,
};
use totem_adapter_sdk::{PureReducer, ReducerBindings, ReducerInterpreter, TestHarness};

const INPUT_PATH: &str = "/template/input";
const OUTPUT_PATH: &str = "/template/state";

/// The host-side wrapper: it adapts the pure fold to the reducer algebra without adding
/// a single decision of its own.
struct TemplateReducer;

impl PureReducer for TemplateReducer {
    type State = Tally;
    type Input = Input;
    type Output = Output;

    fn step(&self, state: &Self::State, input: Self::Input) -> (Self::State, Vec<Self::Output>) {
        let (next, output) = pure_step(state, input);
        (next, vec![output])
    }
}

#[tokio::test]
async fn routed_inputs_become_causally_linked_outputs() {
    let harness = TestHarness::new();
    let input_schema = SchemaName::parse(INPUT_SCHEMA).expect("input schema");
    let output_schema = SchemaName::parse(OUTPUT_SCHEMA).expect("output schema");

    harness
        .register_schema(Schema::new(
            input_schema.clone(),
            json!({ "type": "object" }),
        ))
        .expect("register input schema");
    harness
        .register_thing(INPUT_PATH, vec![input_schema.clone()], Vec::new())
        .expect("mount the input thing");

    let bindings = ReducerBindings::new("template", "/template")
        .expect("bindings")
        .with_input(
            GrantTarget::PathGlob(PathGlob::new("/template/**").expect("input glob")),
            SchemaPattern::Exact(input_schema.clone()),
        )
        .with_output_schema(Schema::new(
            output_schema.clone(),
            json!({ "type": "object" }),
        ))
        .with_input_mapper(|event: &Event| {
            serde_json::from_value::<Input>(event.payload.clone()).ok()
        });

    let interpreter =
        Arc::new(ReducerInterpreter::new(TemplateReducer, bindings).expect("interpreter"));
    harness
        .mount_adapter(Arc::clone(&interpreter) as Arc<dyn Adapter>)
        .await
        .expect("mount");
    interpreter.wait_ready().await.expect("ready");

    let first_input = harness
        .emit(INPUT_PATH, input_schema.clone(), json!({ "amount": 2 }))
        .expect("emit first input");
    let first = harness
        .next_fact_matching(OUTPUT_PATH, output_schema.clone(), Duration::from_secs(5))
        .await
        .expect("first output");
    assert_eq!(first.payload, json!({ "total": 2, "seen": 1 }));
    assert_eq!(first.causality.caused_by, Some(first_input));
    assert_eq!(first.emitter.as_str(), "/adapters/template");

    harness
        .emit(INPUT_PATH, input_schema, json!({ "amount": 3 }))
        .expect("emit second input");
    let second = harness
        .next_fact_matching(OUTPUT_PATH, output_schema, Duration::from_secs(5))
        .await
        .expect("second output");
    assert_eq!(
        second.payload,
        json!({ "total": 5, "seen": 2 }),
        "the second output proves state survived across two bus deliveries"
    );
}
