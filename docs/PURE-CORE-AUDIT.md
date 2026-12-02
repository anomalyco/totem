# Pure-core audit — `crates/totem-core`

Date: 2026-12-02. Branch: `feat/pure-functional-core-kernel`.

This document answers three questions with line citations:

1. **Where does impurity live now?** Every remaining wall-clock, entropy, Tokio and lock call
   site in `crates/totem-core/src/`, split between the pure core and the imperative shell.
2. **Is the adapter side pure yet?** Which adapters are real `A -> B` codecs on
   `totem-adapter-sdk`'s pure algebra, and which are still imperative.
3. **Does anything mirror production logic for simulation?** Every harness in the repo, and
   whether it drives the real code or a copy.

---

## 0. What the pure core is

`crates/totem-core/src/kernel.rs` (4864 lines) is the single implementation of every core
domain decision. It contains **zero** ambient time, entropy, I/O, async or synchronization:

| Marker | `kernel.rs` | `bus.rs` | `path.rs` | `schema.rs` | `grant.rs` | `route.rs` | `event.rs` | `adapter.rs` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `Utc::now` | 0 | 10 | 2 | 0 | 4 | 0 | 0 | 2 |
| `Instant` | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| `Uuid::now_v7` | 0 | 2 | 3 | 0 | 4 | 1 | 4 | 0 |
| `getrandom` | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| `tokio` | 0 | 3 | 0 | 0 | 1 | 1 | 0 | 3 |
| `parking_lot` | 0 | 1 | 1 | 1 | 1 | 1 | 0 | 1 |

Time and identity are arguments, never ambient:

- `step(state, input, now)` — `kernel.rs:4587`
- `IdGen` (deterministic identity source, no entropy) — `kernel.rs:69`
- `MonotonicClock` (pure analogue of the shell's monotonic wall clock) — `kernel.rs:127`

The purity boundary is enforced mechanically by `tests/kernel_purity_rules.rs`:

- `kernel_source_is_free_of_clocks_entropy_io_async_and_synchronization` — a 40-entry
  denylist (`Utc::now`, `SystemTime`, `Instant`, `now_v7`, `getrandom`, `rand::`,
  `std::fs`, `std::net`, `std::process`, `std::env`, `tokio`, `async fn`, `.await`,
  `parking_lot`, `RwLock`, `Mutex`, `Condvar`, `RefCell`, `std::sync::atomic`,
  `std::thread`, `thread_local`, `println!`, `dbg!`, …).
- `shell_modules_route_their_decisions_through_the_pure_core` — the shell must call the
  kernel's decision functions (36 required call sites).
- `shell_modules_do_not_reimplement_core_decision_structures` — the shell must NOT contain a
  second copy of `GrantCheck`, `CausalityRecord`, a rate limiter, a causality ring, a path
  state, a schema map, `evaluate_single`, `by_principal`, `derived_grants`, `parent_of`, or
  any of the shared decision helpers.
- `impure_primitives_live_only_in_the_shell` — the boundary is not vacuous: the shell still
  owns `Utc::now()`, `tokio::sync::oneshot`, `parking_lot::RwLock`, the CSPRNG token key and
  the epoch broadcast channels.

---

## 1. Every impure / mutable call site in `crates/totem-core/src/`

### 1a. Pure core — `src/kernel.rs` (nothing below appears)

No `Utc::now`, no `Instant`, no `SystemTime`, no `Uuid::now_v7`, no `getrandom`, no
`std::fs`, no `std::net`, no `tokio`, no `parking_lot`, no `RwLock`/`Mutex`, no atomics, no
threads. The only mutable state is plain owned data inside `KernelState`
(`kernel.rs:3636`) and the pure sub-states it composes:

| Pure state | Line | Replaces |
| --- | --- | --- |
| `KernelPathState` | `kernel.rs:195` | `PathTreeState` (was in `path.rs`) |
| `KernelSchemaState` | `kernel.rs:573` | the `SchemaRegistry` map |
| `KernelGrantState` | `kernel.rs:739` | `GrantTableState`'s decision half |
| `KernelRateLimiter` | `kernel.rs:1883` | the bus's `RateLimiter` |
| `KernelCausalityRing` / `KernelCorrelationRing` | `kernel.rs:1690` / `kernel.rs:1750` | the bus's rings |
| `RetainedMap` | `kernel.rs:1919` | the bus's retained map |

### 1b. Imperative shell — what remains and why

**`src/bus.rs`** (1234 lines) — supplies clock, entropy, task hand-off and locks:

| Impurity | Line(s) | Why it must stay in the shell |
| --- | --- | --- |
| `Utc::now()` | 355, 412, 454, 573, 779, 860, 908, 1055, 1202, 1224 | the `now` argument every pure decision takes |
| `Instant::now()` / `rate_epoch` | 194, 243, 738 | monotonic scale for the pure rate limiter (`rate_now_ns`, 324) and the request deadline budget |
| `Uuid::now_v7()` | 805, 1221 | `approval_id` and the system-event root trace id |
| `tokio::sync::oneshot` | 27, 65, 74, 815, 949 | the pending-`Ask` and pending-request responders |
| `tokio::time::timeout` | 844, 1007 | the real wait for an approval / a response |
| `parking_lot::RwLock` | 26, 182–201, 236–248 | the bus's mutable tables and the 64 retained-order stripes |
| `EventId::mint()` / `monotonic_utc_now()` | 1196, 1213, 1222 | identity + timestamp for bus-originated events |

Everything else in `bus.rs` is a call into the core: `precheck_emit` (546), `decide_emit` (575), `decide_retained_replay` (447),
`for_each_delivery` (1141), `for_each_request_delivery` (922), `decide_request_grant` (783),
`recheck_ask` (850), `authorize_approval` (1057), `verify_approval_binding` (1079),
`authorize_mount` (401), `authorize_register_schema` (345), `authorize_clear_taint` (319),
`normalize_route` (433), `is_retained_schema` (628), `is_authorized_response` (669),
`collect_handler_responders` (933), `decide_response_delivery` (689), `taints_session` (701) and the core's
`DeliveryDecision::taints_subscriber` (461, 987, 1147),
`apply_retained_update` (641), `evict_stale_retained` (497),
`principal_subscriber_class` (350, 406, 582, 692, 853, 1062),
`count_pending_asks` (819), `count_pending_requests` (953), `mount_source_path` (374).

**`src/path.rs`** (613 lines) — `monotonic_utc_now` (25–42), `ThingId::mint` /
`mint_replacement` (59–75), `Uuid::now_v7` (528), one `RwLock` (440). Every mutation is a
delegation to `KernelPathState`; the guard is taken **before** the clock is read so a mount is
never stamped before it is visible (479–481, 499–500, 506–507, 527–529).

**`src/schema.rs`** (368 lines) — one `RwLock` (300) around `KernelSchemaState`. No clock, no
entropy.

**`src/grant.rs`** (1383 lines) — `getrandom::fill` for the ephemeral token key (983),
`tokio::sync::watch` for the per-principal epoch channels (39, 925–946, 1183), `Utc::now` for
token TTL and listing (1195, 1226, 1257, 1275), `Uuid::now_v7` to seed the pure `IdGen`
(1167, 1226) and for token ids (714, 1260), one `RwLock` (956). All evaluation, mutation,
cascading revocation, delegation and epoch arithmetic is `KernelGrantState`'s.

**`src/route.rs`** (607 lines) — one `RwLock` + one `tokio::sync::Notify` per route queue
(256–257, 272–284), `Uuid::now_v7` for `RouteId::mint` (31). Queue semantics (Latest
drop-oldest, Reliable ack/idempotency, replay dedup) are untouched by this refactor.

**`src/event.rs`** (449 lines) — `Uuid::now_v7` in the ergonomic constructors (31, 51, 165,
175) and `monotonic_utc_now` for timestamps. These are *input constructors*, not decisions:
the core and the simulation build `Event` values explicitly instead.

**`src/adapter.rs`** (1076 lines) — supervisor state (`RwLock` 578), `tokio::spawn` (902),
`tokio::select!` (1046), `watch` shutdown channels (572, 616, 823), `Utc::now` (459, 783).
Adapter-level authorization (`owned_prefix` checks, 167–172 / 198–203) stays here: it is a
supervisor concern, not a bus decision, and the kernel models the bus-level decisions only.

---

## 2. The adapter side: `totem-adapter-sdk` pure algebra + interpreter

### 2a. What `pure/` guarantees

- Three traits, all `(state, input) -> (next state, values)` with no `&mut` and no interior
  mutability: `PollAdapter` (`pure/traits.rs:32-106`), `StreamAdapter`
  (`pure/traits.rs:113-146`), `PureReducer` (`pure/traits.rs:154-166`).
- Side effects are **data**: `HttpSpec` (`pure/http.rs:129-140`) and
  `ThingDelta::{Upsert,Remove,Emit}` (`pure/types.rs:295-319`).
- Identifiers are validated by construction and re-validated on deserialize
  (`pure/types.rs:59-91`, `pure/types.rs:180-230`, `#[serde(try_from)]` at 47-49 / 168-170).
- `HttpSpec::validate` is the egress safety gate (`pure/http.rs:73-107`, `219-368`).
- No `std::time`, `std::sync`, `std::fs`, `std::net`, `async fn`, `Arc<`, `Mutex<`, `rand`,
  `tokio`, `reqwest` or `totem_core` anywhere in `pure/`; every `unwrap`/`panic!` is inside
  `#[cfg(test)]`. Enforced by `totem-adapter-sdk/tests/pure_boundary_rules.rs:33-80`.
- Known gaps: `HttpSpec` constructors do not validate (`pure/http.rs:114-116`);
  `SchemaTag::major()` silently falls back to `1` (`pure/types.rs:246-252`).

### 2b. What `interpreter/` is

The imperative shell that turns a pure adapter into a `totem_core::Adapter`
(`interpreter/mod.rs:9-20`, `126-128`):

- `PollInterpreter::drive` — `tokio::select!`, `interval_at`, egress execution
  (`interpreter/poll.rs:135-284`, `211-220`, `340-343`, `458-473`); wall clock via
  `monotonic_utc_now` (`poll.rs:588-596`).
- `StreamInterpreter` — host `FrameTransport`, `tokio::time::timeout`
  (`interpreter/stream.rs:44-54`, `260-296`, `388-391`); `ChannelFrameTransport` uses
  `mpsc` + `Mutex` (`stream.rs:76-120`).
- `ReducerInterpreter` — subscribe / fold provenance / emit (`interpreter/reducer.rs:153-235`).
- `DiffEngine` — `std::time::Instant` heartbeat, `ctx.register_thing` / `ctx.emit`
  (`interpreter/diff.rs:21`, `176`, `309`, `171`, `203`, `268-283`).
- `egress.rs` re-runs `spec.validate()` and origin-locks scheme/host/port/prefix
  (`interpreter/egress.rs:119-151`, `158-186`, `214-254`).
- Coupling worth knowing: pure state advances **only if every delta emit succeeded**
  (`poll.rs:362-364`, `stream.rs:282-284`), so replay equivalence holds only when emits
  succeed.

### 2c. Adapter-by-adapter verdict

**Pure `A -> B` codecs on the pure algebra (6):**

| Adapter | Evidence |
| --- | --- |
| `sun` | `impl PureReducer` (`src/reducer.rs:94`), `ReducerInterpreter` (`src/host.rs:10-11`) |
| `aladdin` | `impl PollAdapter` (`src/codec.rs:316`), `PollInterpreter` (`src/host.rs:154`); `reqwest`/`tokio` are dev-deps only (`Cargo.toml:19-25`) |
| `shelly` | `src/codec.rs:405`, `src/host.rs:182` |
| `calendar` | `src/codec.rs:309`, `src/host.rs:233` |
| `weather` | `src/codec.rs:138`, `src/host.rs:74-75` |
| `media` | `impl StreamAdapter` (`src/codec.rs:364`) — **plus its own impure shell**: a lazy `tokio::time::interval` inside `FrameTransport::recv` (`src/host.rs:366`, `447`) and egress in `src/transport.rs:765`, `915`. Purity holds for `codec.rs` only. |

**Still imperative (27):** `insteon` (`src/adapter.rs:347`, `src/serial_port.rs:204`),
`hue` (`src/lib.rs:198`, `530`), `lutron` (`src/adapter.rs:373`, `575`),
`homekit` (`src/adapter.rs:10`, `232`; `src/mdns.rs:17`), `homekit-controller`
(`src/lib.rs:687`; `src/store.rs:299`), `flow` (`src/lib.rs:942`, `1072`, `1477`;
`src/script_exec.rs:1090`), `ha-bridge` (`src/adapter.rs:27`, `691`, `830`),
`matter` (`src/transport.rs:23`; `src/adapter.rs:1459`), `esphome` (`src/framing.rs:47`;
`src/adapter.rs:1020`), `mqtt` (`src/transport.rs:31-42`), `http` (`src/poller.rs:238`;
`src/unified.rs:227`), `zwave` (`src/transport.rs:27`; `src/adapter.rs:939`),
`discovery` (`src/listener.rs:10`), `voice` (`src/tts.rs:518`, `862`), `notify`
(`src/sinks.rs:30-31`), `recorder` (`src/store.rs:46`), `backup` (`src/store.rs:39`),
`state` (`src/store.rs:21`, `77`), `presence` (`src/lib.rs:37`, `158`), `energy`
(`src/lib.rs:45`, `530`), `clock` (`src/lib.rs:423`, `489`), `diagnostics`
(`src/adapter.rs:545-547`), `setup` (`src/adapter.rs:514`, `633`), `vault`
(`src/adapter.rs:217`; `src/egress.rs:818`), `config` (`src/store.rs:113`), `federation`
(`src/hub.rs:384`; `src/bridge.rs:563`), `camera` (`src/adapter.rs:109`, `1110`),
`helpers` (`src/counter.rs:26-30`).

`sdk` itself is mixed: `pure/` + `interpreter/` alongside the legacy imperative
`app`/`http`/`serial`/`tcp_json`/`thing` surface (`src/lib.rs:37-49`).

**Conclusion:** the pure adapter algebra is opt-in and used by 6 of 33 adapter crates, all
feature-gated on `totem-adapter-sdk/interpreter`. `totem-core` is now the pure core of the
*bus*; the adapter fleet is not yet a pure fleet.

---

## 3. Simulation and test harnesses: real code or a mirror?

### 3a. Correct — drives production code

| Harness | What it drives | Evidence |
| --- | --- | --- |
| `crates/totem-core/tests/pure_kernel_simulation.rs` | The **real** pure core, plus a parity check against the **real** `EventBus` | `production_bus_and_pure_kernel_reach_the_same_decisions`, `bus_and_kernel_agree_on_request_routing_and_approval` |
| `crates/totem-core/tests/concurrency_perf.rs` | Real `EventBus` under 32 emitters / 64 subscribers | whole file |
| `crates/totem-adapter-sdk/src/testing.rs` (`TestHarness`) | Real hardened `EventBus` + `Supervisor` + `GrantTable`; only convenience helpers | `testing.rs:131-184`, `649-679`, `684-764` |
| `examples/simulated-home` | Real `EventBus`, `Supervisor` and four real adapters; `simulation.rs` is device physics only | `examples/simulated-home/src/lib.rs:435-559`; `tests/smoke.rs:1-6` |
| `crates/totem-adapter-flow/src/clock.rs` | Deterministic clock behind the production `FlowClock` trait | `clock.rs:16-22`, `26-54` |
| `crates/totem-adapter-ha-bridge/src/mock.rs` | Mocks an **external** system over real TCP; production client code runs | `mock.rs:1-6`, `61-80` |
| `crates/totem-adapter-setup/tests/setup_e2e.rs` | Mocks behind production `HuePairer` / `LutronPairer` traits | `setup_e2e.rs:456`, `516`, `630` |
| `crates/totem-adapter-voice/src/stt.rs` | Deterministic STT backend behind the production trait | `stt.rs:149-193` |
| `crates/totem-protocol` | Re-exports core types instead of mirroring them | `src/lib.rs:13-21` |

### 3b. Mirrors production logic — drift risk

**`crates/totem-adapter-flow/src/simulate.rs` is the one real parallel model in the repo.**
It calls the real evaluator (`eval.rs` predicates, transforms, derived events,
`FlowRuntimeState`; `simulate.rs:37-46`, `673`, `689`, `718-725`) but re-implements three
machines:

| Mirrored machine | Simulator | Production | Concrete divergence |
| --- | --- | --- | --- |
| Script interpreter | `simulate.rs:1124-1370` | `script_exec.rs:303-789` | no `MAX_SCRIPT_DELAY_MS` clamp (`1212-1221` vs `525`); no `MAX_SCRIPT_BRANCHES` cap (`1300-1332` vs `600-609`); `deadline_ms` unclamped (`1425-1431` vs `441-443`); `idempotency_key_template` dropped (`1175-1181` vs `396-402`); `Retry` decided by a heuristic (`1338-1367` vs `712-786`) |
| Execution-mode admission | `simulate.rs:1452-1579` | `lib.rs:1257-1286`, `1395-1474` | missing `MAX_FLOW_SCRIPT_RUNS` (`lib.rs:1413`), `max_depth` clamp (`lib.rs:1268`), `MAX_QUEUED_DEPTH` (`lib.rs:1450`), real `Restart` cancellation (`lib.rs:1426-1431`) |
| Pending/hold timers | `simulate.rs:894-1010` | `lib.rs:315-316`, `1488`, `1763-1806` | separate scheduler |

It also substitutes a minted `ThingId` for unresolved targets (`simulate.rs:1031-1062`) where
production skips (`eval.rs:927-930`), passes `extras = [provenance]` instead of
`&[install_provenance]` (`simulate.rs:1022` vs `lib.rs:1325`), hardcodes the principal
(`simulate.rs:347-349` vs `ctx.principal()` at `lib.rs:1317`), never evaluates bus grants for
predicted actions, and ignores `spec.enabled` (live gates at `lib.rs:940`).

**`apps/totem-ui`** builds `FlowSpec` wire JSON by hand (`state.rs:3074-3096`, `2883-2954`,
`2976+`) and re-declares core DTOs (`protocol.rs:68-70`, `300`, `315`, `402`) — intentional per
`protocol.rs:1-4`, but a second model that drifts if the spec serde tags change.

**Not a mirror:** no crate outside `totem-core` re-implements a grant evaluator, a path tree or
a bus.

---

## 4. Verification record

| Gate | Result |
| --- | --- |
| `cargo test -p totem-core` | 88 tests, 0 failures (incl. `concurrency_perf`, `perf_report`, `security_regressions`, `invariants`, `grant_eval_order`, `rules_gate`, `kernel_purity_rules`, `pure_kernel_simulation`) |
| `cargo clippy -p totem-core --all-targets -- -D warnings` | 0 warnings |
| `cargo test -p totem-server -p totem-daemon` | 93 tests, 0 failures |
| `cargo clippy -p totem-server -p totem-daemon --all-targets -- -D warnings` | 0 warnings |
| `cargo check --workspace --all-targets` | clean (all 47 crates) |
| `cargo test --manifest-path ../totem-tear/Cargo.toml --lib` | 32 passed, 1 failed — `public_totem_workspace_is_untouched` fails because the **main** `totem` checkout has an unrelated uncommitted `research/swarm/routine-ux-design.md`; not caused by this branch |
| Perf (`perf_report`) | allocs/event **20.01 / 20.02 / 20.16** and bytes/event **2475.6 / 2618.7 / 3955.5** — byte-identical to the pre-refactor baseline at 1 / 8 / 64 subscribers |
| Perf (`concurrency_perf`) | 163 690 ev/s vs 152 767 ev/s baseline (32 emitters, 8 subscribers) |
| Two read-only Fable 5.2 audits | round 1: 2 High, 3 Medium; round 2: 0 Critical/High, 6 Medium — see §5 |

### Determinism and simulation proofs

- `replaying_the_same_inputs_yields_byte_identical_effects_and_state` — the same input
  sequence and virtual timestamps produce identical effect batches (byte-identical `Debug`)
  and an identical `KernelState`.
- `thirty_days_of_ttl_asks_swaps_renames_and_taint_run_in_milliseconds` — 30 simulated days of
  TTL expiry, `Ask` timeout, hardware swaps, renames and tainted-LLM traffic in **under 5 ms**
  of wall time, with zero sleeps.
- `a_rejected_step_is_atomic_and_never_loses_expiry_effects`,
  `a_rejected_request_never_burns_its_correlation_id_or_rate_token`,
  `a_rate_limited_emit_leaves_the_state_untouched` — a rejected step changes nothing.
- `production_bus_and_pure_kernel_reach_the_same_decisions`,
  `bus_and_kernel_agree_on_request_routing_and_approval` — the production `EventBus` and the
  pure `KernelState` reach the same decisions, including identical error text.

---

## 5. Audit findings and their disposition

Two read-only `claude-agent/fable` (Fable 5.2) audits were run. Every Critical/High finding is
fixed; the Medium findings are fixed except where the behaviour is pinned by an existing test or
is pre-existing and out of scope for this refactor.

| # | Severity | Finding | Disposition |
| --- | --- | --- | --- |
| R1-1 | High | `step` discarded effects (and left mutations) when an input failed | **Fixed** — bounded undo record (`ExpiryUndo`), every arm validates before mutating, plus `KernelInput::Tick`; three tests pin it |
| R1-2 | High | `step`'s orchestration duplicated `bus.rs` decisions | **Fixed** — 14 shared pure functions now used by both (`normalize_route`, `is_retained_schema`, `check_response_binding`, `recheck_ask`, `collect_handler_responders`, `duplicate_correlation_error`, `rate_limited_error`, `rate_limited_rejection`, `approval_audit_schema`, `approval_denial_detail`, `route_is_request_handler`, `effective_subscriber_class`, `principal_subscriber_class`, `count_pending_*`, `mount_source_path`, `precheck_emit`, `clamp_grant_created_at`); the purity gate now fails if the shell re-implements any of them |
| R1-3 | Medium | one grant-state read per route, even for non-matching routes | **Fixed** — `RouteView` carries no principal metadata; `for_each_candidate` resolves it after the filter matches |
| R1-4 | Medium | `PathTree::replace_hardware` no longer atomic; unvalidated ids | **Fixed** — the core derives the generation under the guard, the shell holds the write guard across resolve+mint+replace, and colliding `ThingId`s are rejected |
| R1-5 | Low | mount timestamps read before the write guard (H3 window) | **Fixed** — guard first, then clock and identity |
| R1-6 | Low | rate limiter lost sub-millisecond precision | **Fixed** — nanosecond scale, `ceil_ms` rounding |
| R1-7 | Low | `GrantEvaluator` default silently disabled rate limits | **Fixed** — `evaluate_check_with_limits` and `principal_meta_of` are required methods |
| R1-8 | Low | `emit` held `pending_requests.read()` across grant evaluation | **Fixed** — owned binding, guard released first |
| R1-9 | Low | the core's taint decision was re-derived in the shell | **Fixed** — `DeliveryDecision::taints_subscriber` is used everywhere; `apply_taint` is gone |
| R1-10 | Low | `subscribe` cloned every retained `Arc` before filtering | **Fixed** — `decide_retained_replay` takes `&RetainedMap` and filters borrowed; eviction uses `PathLookup::has_mounts` |
| R1-11 | Low | unused `pre_dispatch_visited_buses` clone per emit | **Fixed** — field removed |
| R1-12 | Low | M4 handler predicate existed twice | **Fixed** — `Route::is_request_handler` delegates to `kernel::route_is_request_handler` |
| R1-13 | Low | the model's H3 comparison mixed two clocks | **Fixed** — `clamp_grant_created_at` inside the pure grant state, with an explicit ceiling from the shell (`monotonic_utc_now`) and from `step` (`state.stamp(now)`) |
| R1-14 | Info | post-`Ask` re-check reused the pre-wait class | **Fixed** — both sides re-read the class after the wait |
| R1-15 | Info | delegated/cascaded grant ids were not UUIDv7 | **Mitigated** — `IdGen` now stamps version/variant bits; ids are unique and well-formed but not time-sortable |
| R1-17 | Info | `ask_expires_at` relied on the caller clamping | **Fixed** — clamps internally |
| R2-F1 | Medium | cap rejections still burned the correlation id / rate token | **Fixed** — the undo record covers both for `Request` inputs; pinned by a test |
| R2-F2 | Medium | `created_at` clamp was step-only and equality-unsafe | **Fixed** — moved into `KernelGrantState::add_grant*`; `step` stamps through the monotonic clock |
| R2-F3 | Medium | `replace_hardware` can rebind a path another Thing has taken over | **Pre-existing, not changed** — `tests/concurrency_perf.rs:621-657` explicitly pins this takeover behaviour |
| R2-F4 | Low/Med | a rate-limited emit mutated the limiter | **Fixed** — phase 1 is read-only; phase 2 prunes and records |
| R2-F5 | Low/Med | a late approval of an expired `Ask` diverged (kernel said "not found") | **Fixed** — the sweep skips the targeted approval, so the exact "approval expired" binding rejection is reached and the entry is consumed |
| R2-F6 | Low/Med | a pending waiter can be overwritten after correlation-ring eviction | **Pre-existing, not changed** — behaviour identical to `HEAD`; recorded here as a follow-up |
| R2-F7 | Low | handler predicate used the attach-time class | **Fixed** — the live effective class decides (fail-closed) |
| R2-F8 | Low | `step` cloned all pending state; `dispatch` cloned all routes | **Fixed** — the undo record moves only the expired entries; route clones are model-only |
| R2-F9 | Low | shell and kernel disagreed on a non-loop causality error | **Fixed** — both surface it to the requester as a rejection |
| R2-F10 | Low | invalid emits paid for state reads before cheap rejection | **Fixed** — `kernel::precheck_emit` runs before any guard |
| R2-F11 | Low | `HashMap`/`HashSet` `RandomState` in the pure core | **Accepted and documented** — no effect or decision depends on iteration order (verified for `prune_index`, `collect_cascade_grant_ids`, both rings and the limiter); `by_principal` and `principals` stay hashed because grant evaluation is the hot path. State equality is content-based (`PartialEq`), and the replay test compares ordered projections plus byte-identical effects |
| R2-F12 | Low | `now_ns` froze outside 1970–2262 | **Fixed** — same microsecond fallback as `MonotonicClock` |
| R2-F13 | Low | response-binding error leaks the pending target before the grant check | **Pre-existing, not changed** — identical to `HEAD`; recorded as a follow-up |
| R2-F14 | Low | system-bus fallback can mint an unmounted `ThingId` | **Pre-existing, not changed** — recorded as a follow-up |
| R2-F15 | Info | unused `dispatch` parameter, `deadline_at` duplicating `ask.expires_at`, predictable `IdGen` output, one wasted clone in retained replay, `Subscribe` overwriting an existing `RouteId` | Recorded; none affects a decision or an invariant |

### Known, deliberate model limits

The pure state machine cannot express three things the shell can, and says so rather than
faking them:

1. **Queue outcomes.** `QueueFull` / `Closed` do not exist in the model, so its
   `delivered_to_handler == 0` branch is unreachable; the shell's backpressure isolation (N1)
   has no model counterpart.
2. **Taint timing.** The model taints on every accepted delivery; the shell taints only on
   `Enqueued | Deduplicated`. The decision (`taints_session`) is shared; the acceptance
   condition is not modellable.
3. **Adapter-level authorization.** `owned_prefix` checks live in `adapter.rs`, so
   `MountThing` / `Unmount` / `ReplaceHardware` carry no principal in `KernelInput`.
