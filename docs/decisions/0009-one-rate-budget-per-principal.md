# 0009, A rate limit is one budget for everything a principal does

Status: proposed, needs both founders

Records a change to `crates/totem-core/src/kernel.rs` (`KernelRateLimiter`,
`KernelGrantState::evaluate_with_limits`).

## Problem

`docs/security.md` promises that an assistant makes at most 30 changes a minute. The `agent`
role has one grant per kind of change (switches, brightness, climate, fans, media, scenes),
each "30 a minute", and the rate limiter kept one bucket per `(principal, grant)`. After 30
switch changes an assistant could still change brightness 30 times, activate scenes 30 times,
and so on: several hundred device changes a minute, none of them refused.

## Options

1. **One grant with a list of families.** Grants match one schema pattern; a list would be a
   new pattern kind in every grant table, API and manifest. Rejected.
2. **A shared budget id on `RateLimit`.** Explicit, but every token minted before would keep its
   per-grant buckets until it was minted again, and a token is shown only once. Rejected.
3. **A rate limit is a budget of the principal: its grants with the same limit share it.**
   Chosen.

## Chosen

Option 3. `KernelRateLimiter` keeps one bucket per `(principal, RateLimit)`, and one action is
counted once per bucket, however many of its matching grants carry that limit. A different
limit is a budget of its own, and every budget that matches an action must have room for it,
across the principal and its ancestors as before. A refusal still carries when the oldest
counted action leaves the window.

The `agent` role's change grants all carry 30 a minute, so they are now one budget: a toggle, a
scene's activation and each change the scene makes all count. Its grants for reading routines
and scenes carry no limit, so reading is never counted. A token minted by an older hub gets the
role's current limits when the hub starts or first sees it; its stored grants are unchanged.

## What it costs

- Two grants of one principal with the same limit can no longer be separate budgets. Nothing in
  the hub gives one principal two such grants meant to be counted apart, and sharing only ever
  makes a limit stricter (a federation peer's grants included).
- The bucket key holds the limit itself rather than a grant id, so changing a principal's limit
  starts a fresh budget, as replacing its grant did before.
