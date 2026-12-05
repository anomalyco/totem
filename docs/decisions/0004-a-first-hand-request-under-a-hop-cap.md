# 0004, A first-hand request under a grant that caps hops

Status: proposed, needs both founders

Records a change to `crates/totem-core/src/kernel.rs` and `crates/totem-core/src/bus.rs`
(`fit_first_hand_hop_budget`).

## Problem

An event's `hop_count` is a remaining budget: a new event starts with `DEFAULT_HOP_COUNT` (16)
and every dispatch spends one. A grant's `max_hops` is checked as `hop_count > max_hops`, so it
caps how much budget an event under that grant may still carry: an action under it can set off
at most that many further hops. The helpers' group fan-out uses it that way, and lowers its own
forwarded requests to the cap before sending them.

The `agent` role's request grants carry `max_hops: 4`, meant as "an assistant's action may
ripple through a routine or two, never through a long chain". But nothing lowers an assistant's
request: the hub's API and the assistant server build every request with the full default
budget, because the sender of a first-hand request names no budget. Every agent request
arrived with 16 left, failed `16 > 4`, and was refused. Agents and `totem-mcp` could control
nothing, and the 30-a-minute limit was never reached.

## Options

1. **Raise the agent cap to 16.** Makes it mean nothing. Rejected.
2. **Read `max_hops` as hops travelled (`16 - hop_count`).** A first-hand request would pass,
   but the cap would no longer bound what an assistant's action sets off, which is what it is
   for, and the group fan-out (which relies on the remaining-budget reading) would start
   refusing chained requests. Rejected.
3. **Lower the budget at each sender.** Every client and server that builds a request for a
   capped principal would need to know its grants. Easy to miss one. Rejected.
4. **The bus fits a first-hand request's budget to the cap.** Chosen.

## Chosen

Option 4. Before the grant decision for a request, `fit_first_hand_hop_budget` looks at
requests that nothing on the bus caused (`caused_by` is empty), that crossed no bus
(`visited_buses` is empty) and that still hold exactly `DEFAULT_HOP_COUNT`. For such a request,
when the grants refuse it only because of `max_hops`, the budget is lowered to that cap and the
decision is taken again. The same function runs in the shell (`EventBus::request`) and in the
pure `step`, so both stay one implementation.

A request that is part of a chain keeps the budget the chain left it; when that is still more
than the cap allows it is refused exactly as before. The federation peer check and the group
fan-out are unchanged.

## What it costs

- A first-hand request under a capped grant is now delivered with the capped budget instead of
  being refused. That is what its sender could always have done by choosing a smaller budget,
  so no principal gains anything it could not already do.
- The decision for such a request is evaluated twice (at most a handful of times when nested
  caps differ). Grant evaluation is a pure scan over one principal's grants, so the cost is
  small and only paid by capped principals.
