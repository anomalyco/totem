//! The Wasm shell: the only file in this adapter that touches the host.
//!
//! It decodes the routed event payload into [`Input`], hands it to the pure [`step`]
//! function from the crate root, and emits the resulting [`crate::Output`] through the
//! capability-gated host import. There is no filesystem, socket, environment, clock or
//! process access here: the host performs every effect, under the grants in
//! `manifest.json`.

use totem_wasm_guest_sdk::{host, AdapterResult, EventEnvelope, GuestAdapter};

use crate::{step, Input, Tally, INPUT_SCHEMA, OUTPUT_PATH, OUTPUT_SCHEMA};

/// The shell's whole state: one [`Tally`] the host keeps alive across events.
#[derive(Debug, Default)]
struct TemplateAdapter {
    state: Tally,
}

impl GuestAdapter for TemplateAdapter {
    fn on_event(&mut self, event: EventEnvelope) -> AdapterResult<()> {
        if event.schema != INPUT_SCHEMA {
            return Ok(());
        }
        let input: Input = event.payload()?;
        let (next, output) = step(&self.state, input);
        // Emit first, commit second: if the host refuses the emit, the input produced no
        // output and must not be counted, or the next output would claim a total that no
        // fact on the bus supports.
        host::emit_json(OUTPUT_PATH, OUTPUT_SCHEMA, &output, Some(&event.id))?;
        self.state = next;
        host::log_info(&format!(
            "template total {} after {} inputs",
            output.total, output.seen
        ));
        Ok(())
    }
}

// The generated Component Model export shims expand `unsafe`, so the lint is relaxed for
// this module only; `rustc` ignores an attribute placed on a macro invocation, so the
// `export_adapter!` call lives inside a module that carries the allow instead.
#[allow(unsafe_code)]
mod exports {
    use super::TemplateAdapter;

    totem_wasm_guest_sdk::export_adapter!(TemplateAdapter);
}
