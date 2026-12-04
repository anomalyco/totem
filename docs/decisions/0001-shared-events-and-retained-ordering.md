# 0001, Shared immutable events and per-key retained ordering in the core

Status: implemented on `dev` in 03159d7; both founders' sign-off is not recorded

## Problem

The core fanned an event out by deep-cloning it for every subscriber. A 64-subscriber
deployment therefore paid roughly 1,000 heap allocations per emitted event, and the
`retained` write guard was held across the whole fan-out, grant evaluation, route
matching and every queue push, so a single emit serialized the entire bus.

Measured on `crates/totem-core/tests/perf_report.rs` before this change (debug build):

| subscribers | allocations / event | bytes / event | events / sec |
| --- | --- | --- | --- |
| 1 | 46.01 | 4,809.9 | 157,258 |
| 8 | 158.03 | 16,132.8 | 46,004 |
| 64 | 1,054.16 | 110,333.6 | 5,657 |

## Options considered

1. **Keep cloning, add more caching.** Cache the schema descriptor and mount timestamp per
   emit. Removes some allocations but still allocates per subscriber per event.
2. **Share the event behind `Arc<Event>` internally, clone once at the public boundary.**
   The retained map, the dispatched copy and every route queue reference one immutable
   event; only `Subscription::recv` / `try_recv` materialize the owned `Event` the public
   `Delivery` requires. Removes the per-subscriber clone without touching the public API.
3. **Change `Delivery.event` to `Arc<Event>`.** Breaks every consumer across the workspace.
   Rejected.

For retained ordering, holding `retained.write()` across the fan-out (the old behaviour)
gives a global total order but re-serializes the bus. Releasing it before the fan-out
loses the guarantee that a subscriber's last delivered value equals the retained last
value when two threads emit the same `(ThingId, SchemaName)`.

## Chosen

Option 2, plus:

- A retained emit takes `retained.write()` across the retained insert **and** the routes
  snapshot, then releases both before the fan-out. That keeps the subscribe/emit
  atomicity argument intact (a subscriber either replays an event or receives it live,
  never both, never neither) while moving grant evaluation and queue pushes out of the
  critical section.
- A non-retained schema never enters the retained map, so a non-retained emit takes no
  retained guard at all.
- Retained emits that share a `(ThingId, SchemaName)` key are serialized end to end
  through one of 64 `RwLock<()>` stripes, so the order a subscriber observes always
  matches the order the retained map was updated in. Different keys stay parallel.
- `GrantTable` indexes grants per principal with precomputed specificity keys and
  evaluates in a single pass, so a delivery check no longer scans every grant in the
  table or allocates an intermediate match list.
- `PathTree` keeps a reverse `ThingId -> Vec<Path>` index, making `paths_for` O(1) instead
  of a scan over every mount, and `PathGlob::matches` compares segments without
  allocating.

## What it costs

- Concurrent emits on *different* retained keys, and concurrent non-retained emits, no
  longer have a single global fan-out order. Same-thread order and same-retained-key
  order are preserved. Cross-thread ordering between unrelated events was never a
  documented guarantee.
- One extra uncontended stripe acquisition per retained emit.
- `PathTree` and `GrantTable` each carry a second index that must be kept in sync with
  the primary structure on every mutation; both are covered by tests that compare the
  index against the primary structure.

## Measured after

Same benchmark, same build profile:

| subscribers | allocations / event | bytes / event | events / sec |
| --- | --- | --- | --- |
| 1 | 20.01 | 2,475.6 | 225,152 |
| 8 | 20.02 | 2,618.7 | 118,827 |
| 64 | 20.16 | 3,955.5 | 24,218 |

Concurrent throughput (32 emitting threads, 8 subscribers) went from 31,206 to 249,295
events/sec.

## Invariants

No public API changed and no primitive changed meaning. BUG-1..BUG-5 stay closed: the
external model-based and property-based verification suites report the same results on
this branch as on the base commit, including "none found" for every BUG-1..BUG-4
counterexample search.
