# MCP simulation

Run from the workspace root:

```sh
cargo test --release -p wrath-mcp --lib server::simulation -- --nocapture
```

The first run builds the binary. Use the `finished in` time from **libtest**
for the eight-second target, excluding Cargo and compilation. For a separate
wall-clock measurement, pass `server::simulation --nocapture` to the executable
printed by `cargo test --release -p wrath-mcp --lib --no-run`. Measure on an
idle host, with the default parallel test runner. Time is a performance target,
not an input to the simulation.

Each of seven tests runs seeds 0 through 999. `WRATH_SIM_SEEDS` selects a
different positive count for a local investigation or a soak. Each worker
has its own paused, current-thread runtime. The printed counts are for one
pass: a second independent instance executes each operation in lockstep.
There is also a test that minimizes three injected observation faults.
Paste a generated regression into `wrath-mcp/src/server/simulation.rs`.

## Boundaries

* This crate owns the virtual clock, mounted household, simulated radio,
  recorder inputs and hub exchanges. It drives `KernelState` with seeded
  identities. It uses the hub's real admission, route delivery, ledger,
  confirmation, receipt and compare-and-swap decisions. The server's change
  keys and the flow engine's replay and shadow interpreters are shared.
* The existing MCP library test harness owns the other end of the channel.
  It uses the JSON-RPC dispatcher, authenticated agent check, inventory
  updates, event classification, replay window and notification encoder.
  A disconnect cancels the MCP subscription while its scoped hub feed
  continues. No simulated process opens a socket or starts an SSE task.
* The oracle labels input ancestry before stamping and observes deliveries,
  tickets, overrides and actual serialized frames. It checks preview/live
  equivalence and compares both worlds after each operation. The fixture
  budget is under 5,400 bytes for the catalog and at most 7,200 bytes for
  other frames, including escaping. Four bytes per token is an estimate.
* A blind is Critical. The owner starts its eight-second movement. An
  assistant's attempt is refused. The same schedule exercises keyed retries
  and delayed confirmation on a reversible thermostat.

The fixtures simulate device and management replies. They do not exercise
the HTTP router, OS networking, real adapter scheduling, or persistent stores.
Keep the existing real-hub tests for those boundaries.
