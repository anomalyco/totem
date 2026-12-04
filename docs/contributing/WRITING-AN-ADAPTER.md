# Writing an adapter

Start from `totem dev adapter new <name>` or a copy of
[examples/wasm-adapter-template](../../examples/wasm-adapter-template/).
`totem dev adapter --help` lists every step from the scaffold to a signed verification, and the
gates say what they refuse. What follows is what the tools cannot tell you.

**Keep the adapter a pure function with a thin shell.** `src/lib.rs` folds state and input into
the next state and an output, with no clock, randomness, I/O or host call; `src/guest.rs` only
decodes an event, calls the fold and emits the result. That split is the point: the tests are
function calls that run in milliseconds and replay from a recording, the same fold runs on a
real bus in a test and inside the sandbox in production, and the sandbox has nothing to reason
about but the capabilities the manifest declares. Put a decision in the shell and you lose all
three.

**A key you made yourself proves nothing to anyone else.** A signed verification against your
own keyring shows that every gate ran; nobody downstream has your public key, so it is not a
reason for them to trust the package. Publishing means a signature from a key they already
trust, at a trust tier above `local_unverified`.

**Widening an adapter's security boundary is a decision for people, outside the pipeline.**
The capability-diff gate fails a release on `escalation_required` and has no override, no
approval flag and no exception list, on purpose. Do not add one to get a release through.
