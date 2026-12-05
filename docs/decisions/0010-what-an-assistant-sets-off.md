# 0010, What an assistant sets off: the home's reach, never a Critical Thing

Status: proposed, needs both founders

Records a change to `crates/totem-core/src/kernel.rs` (`WithheldHops`,
`CausalityRecord::withheld`, `PendingAsk::withheld`, `CausalityOutcome`,
`enforce_causality_and_provenance`, `fit_first_hand_hop_budget`, `evaluate_single`),
`crates/totem-core/src/grant.rs` (`DenyReason::FollowsFromAssistant`) and
`crates/totem-core/src/bus.rs` (the request path records what was held back).

## Problem

Decision 0008 says a routine that runs on its own trigger acts with the routines engine's
access, and `docs/security.md` says that what follows from an assistant stays marked through
every routine and scene it sets off and never reaches a lock, garage door, cover, valve or the
alarm. Two things did not hold:

- **The assistant's hop cap followed the home's routines.** Decision 0004 fits an assistant's
  first-hand request to its `max_hops` (4) by lowering its budget, and every event the chain
  causes inherits that budget. A scene the assistant activated, whose change set off a routine,
  whose change set off another, ran out of hops: the second routine's change was dropped with
  only a log line. The same scene activated by the owner ran both routines.
- **A routine an assistant set off could ask to open a valve.** Running with the engine's
  access, its request on a Critical Thing became an approval for the owner, so something an
  assistant was told could still end at a protected device, needing only a click.

## Options

For the hop cap:

1. **Raise the `agent` cap.** Moves the edge (a scene and three routines, a group in a scene)
   without removing it, and the drop stays silent. Rejected.
2. **Start a routine's own changes with a fresh budget.** Loses loop protection for chains that
   pass through a routine. Rejected.
3. **Give back what the cap held back once someone else speaks in the chain.** Chosen.

For Critical Things:

1. **Leave it to the routines engine.** It is not the only part of the hub that acts on what it
   hears, and it would need to know the rule. Rejected.
2. **The core refuses a Critical request that follows from an assistant when someone other
   than an assistant sends it.** Chosen. The assistant's own requests stay decided by its
   grants and its rule from decision 0005.

## Chosen

- `fit_first_hand_hop_budget` returns what it held back (`WithheldHops`: by whom, how many) and
  the request's `CausalityRecord` (and a request waiting for an approval) keeps it. Events
  caused by it inherit it while the same principal speaks: the assistant, or the routines
  engine and helpers acting for it under decision 0008, so the cap still bounds everything done
  as the assistant. The first event anyone else emits in the chain (a Thing reporting its new
  state, a routine on its own trigger) gets the held-back hops added to the budget it copied,
  capped at `DEFAULT_HOP_COUNT`. The chain then reaches exactly as far as it would have for a
  person, never further, so loop protection is unchanged.
- `evaluate_single` refuses (`DenyReason::FollowsFromAssistant`) a `Request` on a Critical
  schema whose provenance is LLM-derived when the requester is not an LLM agent. It is checked
  after the grants found a match and before any `Ask`, so nothing waits for an approval. The
  refusal is the bus's usual synthetic rejection at the Thing's path, with the reason in words,
  so the activity stream and history show what was not done and why.

## What it costs

- The assistant's hop cap now bounds only what is done as the assistant. A routine its change
  sets off runs with the home's usual reach; a long chain of routines is stopped by the same
  loop guard as everyone's.
- One more field on every causality record, set only on a chain an assistant (or another
  capped principal) started.
- A routine an assistant set off can no longer reach a Critical Thing, even with the owner's
  approval. The owner can still run the same routine by hand, which acts as the owner.
