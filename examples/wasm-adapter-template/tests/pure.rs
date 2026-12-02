//! Native tests for the pure core: no bus, no runtime, no host, no clock.
//!
//! Every test here is a plain function call, so the whole file runs in milliseconds.
//! That is the point of keeping `src/lib.rs` free of I/O: an adapter's behaviour is
//! checked by folding values, not by waiting for a transport.
//!
//! The pure core is included by path rather than linked as a crate: the library is a
//! `cdylib` only (see the comment next to `crate-type` in `Cargo.toml`), which is what
//! keeps the Wasm component free of `wasi:clocks/wall-clock`.

#[path = "../src/lib.rs"]
#[allow(dead_code)]
mod adapter;

use std::fs;
use std::path::PathBuf;

use adapter::{parse_input, step, Input, Output, Tally, INPUT_SCHEMA, OUTPUT_SCHEMA};
use serde_json::json;

fn input(amount: i64) -> Input {
    Input { amount }
}

/// Reads a file that ships next to `Cargo.toml`.
fn read_shipped(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(name);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

#[test]
fn schemas_are_the_pair_the_shipped_manifest_declares() {
    let manifest: serde_json::Value =
        serde_json::from_str(&read_shipped("manifest.json")).expect("manifest.json parses");

    assert_eq!(
        manifest["schemas_accepted"],
        json!([INPUT_SCHEMA]),
        "the input schema constant must be exactly what the manifest accepts"
    );
    assert_eq!(
        manifest["schemas_emitted"],
        json!([OUTPUT_SCHEMA]),
        "the output schema constant must be exactly what the manifest emits"
    );
}

#[test]
fn first_input_folds_from_the_default_state() {
    let (state, output) = step(&Tally::default(), input(2));
    assert_eq!(state, Tally { total: 2, seen: 1 });
    assert_eq!(output, Output { total: 2, seen: 1 });
}

#[test]
fn state_accumulates_across_inputs() {
    let mut state = Tally::default();
    let mut outputs = Vec::new();
    for amount in [2, 2, 3] {
        let (next, output) = step(&state, input(amount));
        state = next;
        outputs.push(output);
    }

    assert_eq!(state, Tally { total: 7, seen: 3 });
    assert_eq!(
        outputs,
        vec![
            Output { total: 2, seen: 1 },
            Output { total: 4, seen: 2 },
            Output { total: 7, seen: 3 },
        ]
    );
}

#[test]
fn the_same_inputs_always_produce_the_same_outputs() {
    // Two independent folds, each compared against a fixed expected vector: a fold that
    // agreed only with itself (same process, same code, same inputs) would prove nothing,
    // so the pinned values are the assertion and the second fold proves repeatability.
    let expected = vec![
        Output { total: 1, seen: 1 },
        Output { total: -3, seen: 2 },
        Output { total: 6, seen: 3 },
    ];
    let expected_state = Tally { total: 6, seen: 3 };

    let fold = || {
        let mut state = Tally::default();
        let mut outputs = Vec::new();
        for amount in [1, -4, 9] {
            let (next, output) = step(&state, input(amount));
            state = next;
            outputs.push(output);
        }
        (state, outputs)
    };

    assert_eq!(fold(), (expected_state, expected.clone()));
    assert_eq!(fold(), (expected_state, expected));
}

#[test]
fn folding_never_mutates_the_state_it_was_given() {
    let start = Tally { total: 5, seen: 1 };
    let (next, _) = step(&start, input(1));
    assert_eq!(start, Tally { total: 5, seen: 1 });
    assert_eq!(next, Tally { total: 6, seen: 2 });
}

#[test]
fn arithmetic_saturates_instead_of_overflowing() {
    let (state, output) = step(
        &Tally {
            total: i64::MAX,
            seen: 0,
        },
        input(1),
    );
    assert_eq!(state.total, i64::MAX);
    assert_eq!(output.total, i64::MAX);

    let (state, _) = step(
        &Tally {
            total: i64::MIN,
            seen: 0,
        },
        input(-1),
    );
    assert_eq!(state.total, i64::MIN);

    let (state, _) = step(&Tally::default(), input(0));
    assert_eq!(
        state.seen, 1,
        "an input is counted even when it adds nothing"
    );
}

#[test]
fn input_defaults_amount_to_zero() {
    let parsed: Input = serde_json::from_str("{}").expect("amount is optional");
    assert_eq!(parsed, Input { amount: 0 });

    let parsed: Input = serde_json::from_str(r#"{"amount":-3}"#).expect("amount parses");
    assert_eq!(parsed, Input { amount: -3 });
}

#[test]
fn parse_input_rejects_a_payload_that_is_not_the_schema() {
    assert_eq!(parse_input(r#"{"amount":7}"#), Some(Input { amount: 7 }));
    assert_eq!(parse_input("{}"), Some(Input { amount: 0 }));
    assert_eq!(parse_input("not json"), None);
    assert_eq!(parse_input(r#"{"amount":"seven"}"#), None);
}

#[test]
fn parse_input_rejects_a_field_the_schema_does_not_declare() {
    // `package.json` declares `additionalProperties: false` for `template.input@1`, so an
    // unknown field is a payload that does not match the schema.
    assert_eq!(parse_input(r#"{"amount":7,"unit":"kg"}"#), None);
    assert_eq!(parse_input(r#"{"unit":"kg"}"#), None);
    assert_eq!(parse_input(r#"{"Amount":7}"#), None);

    let package: serde_json::Value =
        serde_json::from_str(&read_shipped("package.json")).expect("package.json parses");
    let input_schema = package["schema_definitions"]
        .as_array()
        .expect("schema_definitions is an array")
        .iter()
        .find(|definition| definition["name"] == json!(INPUT_SCHEMA))
        .expect("the input schema is declared");
    assert_eq!(
        input_schema["json_schema"]["additionalProperties"],
        json!(false),
        "the rejection above is only meaningful while the schema declares additionalProperties false"
    );
}

#[test]
fn output_encodes_as_the_template_output_payload() {
    let (_, output) = step(&Tally::default(), input(4));
    assert_eq!(
        serde_json::to_value(output).expect("output encodes"),
        json!({ "total": 4, "seen": 1 })
    );
}
