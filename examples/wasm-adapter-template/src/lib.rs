//! Reference Totem adapter: the pure `A -> B` core a new author copies.
//!
//! An adapter is a function, not a task. [`step`] folds one `template.input@1` payload into
//! the next [`Tally`] and the `template.output@1` payload that state implies. There is no
//! clock, no randomness, no I/O and no host call anywhere in this file, so the same input
//! always produces the same output: it can be tested natively in milliseconds
//! (`tests/pure.rs`), replayed from a recording, and proven on a real bus (`tests/bus.rs`).
//! `src/guest.rs` is the only file that talks to the host, and only to emit and to log.
//!
//! Copy this directory, rename the schema constants and replace [`step`] with your own
//! fold. Everything else — the shell, the manifest, the package — stays the same shape.

#![deny(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Schema this adapter consumes.
pub const INPUT_SCHEMA: &str = "template.input@1";

/// Schema this adapter produces.
pub const OUTPUT_SCHEMA: &str = "template.output@1";

/// The one path this adapter emits on, under its owned prefix.
///
/// Declared here rather than in the shell so a native test can check it against the emit
/// grant in `manifest.json`.
pub const OUTPUT_PATH: &str = "/adapters/template/state";

/// Everything the adapter remembers between inputs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// Running sum of every `amount` folded in so far.
    pub total: i64,
    /// How many inputs have been folded in.
    pub seen: u64,
}

/// One `template.input@1` payload.
///
/// `deny_unknown_fields` mirrors the `additionalProperties: false` of the input schema
/// declared in `package.json`: an unexpected field is a payload that does not match the
/// schema, not an input with extra decoration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    /// Amount added to the running total; absent means zero.
    #[serde(default)]
    pub amount: i64,
}

/// One `template.output@1` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Output {
    /// Running total after this input.
    pub total: i64,
    /// Inputs folded in so far, this one included.
    pub seen: u64,
}

/// Folds one input into the next state and the output that state implies.
///
/// Total by construction: arithmetic saturates instead of overflowing and there is no
/// failure path, so a caller never has to reason about a partial fold.
#[must_use]
pub fn step(state: &Tally, input: Input) -> (Tally, Output) {
    let next = Tally {
        total: state.total.saturating_add(input.amount),
        seen: state.seen.saturating_add(1),
    };
    (
        next,
        Output {
            total: next.total,
            seen: next.seen,
        },
    )
}

/// Decodes one `template.input@1` payload, or `None` when it does not match the schema.
///
/// "Matches the schema" means what `package.json` declares for `template.input@1`: a JSON
/// object whose only property is an optional integer `amount`, with
/// `additionalProperties: false`. So `{"amount": 1}`, `{}` and `{"amount": 1, "unit": "kg"}`
/// decode as `Some`, `Some` and `None` respectively. This is a decode-time check of the
/// declared shape, not a general JSON Schema validator.
///
/// Decoding is part of the pure core so a fixture can be replayed straight from text.
#[must_use]
pub fn parse_input(payload_json: &str) -> Option<Input> {
    serde_json::from_str(payload_json).ok()
}

#[cfg(target_arch = "wasm32")]
mod guest;
