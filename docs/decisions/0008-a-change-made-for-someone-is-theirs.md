# 0008, A change the hub makes for someone is decided as theirs

Status: proposed, needs both founders

Records a change to `crates/totem-core/src/kernel.rs` (`caller_to_act_for`, `deputy_permits`,
`CausalityRecord::asked`, `KernelInput::RequestForCaller`, `KernelInput::AllowActingForCallers`),
`crates/totem-core/src/grant.rs` (`GrantTable::allow_acting_for_callers`),
`crates/totem-core/src/bus.rs` (`EventBus::request_for_caller`) and
`crates/totem-core/src/adapter.rs` (`AdapterContext::request_for_caller`).

## Problem

Some changes reach a device through a part of the hub rather than from the person who asked:
a toggle (the routines engine decides on or off, one toggle at a time per device), a scene, and
a routine run by hand. That part sent the change as itself, with its own access. Two things went
wrong:

- Guests and assistants could turn an in-hub switch on and off, but their toggle was refused:
  they could not reach the routines engine at all.
- Whoever could reach it borrowed its access. An assistant's scene change was the engine's, so
  it lost the assistant's mark and its rate limit; a family member's scene change of a lock
  was approved as the engine's; the owner's run of a routine waited for an approval of a
  change the owner may make directly. This is the confused deputy: the engine's access, used
  on someone else's behalf.

The rule a person expects: what a token may do directly, it may do through every convenience,
and nothing more.

## Options

1. **Each deputy checks the caller's grants itself, then sends as itself.** The deputy would
   need a copy of every rule the core applies (grants, the rule for Critical Things, rate
   limits, the mark, approvals), and approvals would still be listed as the deputy's. Rejected.
2. **Clients read the state and send on or off themselves.** Loses flips when toggles arrive
   together, which is why the toggle moved into the hub. Rejected.
3. **The deputy sends the change as the one who asked, and the core decides it as theirs.**
   Chosen.

## Chosen

Option 3:

- When a request is dispatched, the core remembers in its causality record who sent it and
  which handlers were handed it (`CausalityRecord::asked`).
- A part of the hub the host names (`GrantTable::allow_acting_for_callers`, kernel input
  `AllowActingForCallers`; no grant, manifest or API call can add to the set) may send a request
  with `request_for_caller`. The core accepts it only when the request follows (`caused_by`)
  from a request the core still remembers handing to that part; otherwise it is refused before
  anything is sent (`caller_to_act_for`).
- The deputy's own grants must allow it (an `Ask` counts as allowed there): it can never be
  used to reach what it may not reach itself (`deputy_permits`).
- Then the emitter becomes the one who asked, and everything else is the ordinary request path:
  their grants, their rule for Critical Things, their rate limits, their mark (an assistant's
  kind stamps the request as LLM-derived), and an approval listed as theirs.
- The deputy's waiter still counts against the deputy's own cap of requests waiting at once, so
  a toggle storm by one person is bounded by the engine's limits as before.

The hub names the routines engine and the helpers (whose groups, such as "all the yard lights",
pass a change on to each member). The engine sends a toggle, every change of a scene activated
through it, and every change of a routine run by hand with `request_for_caller`; a group sends
each member's change that way. A routine that runs on
its own trigger was asked by nobody, so it acts as the engine, and its unlock still waits for a
person.

The household roles change to match: a guest and an assistant may ask the routines engine for a
toggle (and a guest hears that answer and nothing else the engine says), and both may ask a
switch held in the hub to flip itself (`switch.toggle.request@1`), which is the same change as
turning it on or off.

## What it costs

- A third host-only list beside decisions 0002 and 0005. Who may act for others is the grants
  plus this list; an audit reads both.
- A routine run by hand acts for the one who ran it for as long as the core remembers the run
  request (the last 8,192 events). A step that comes later than that (a long wait in a busy
  hub) is refused rather than sent with the engine's access.
- An assistant's toggle is counted once, as its change of the device; the request to the engine
  itself carries no rate limit. A scene counts each of its changes.
- The owner's run of a routine that unlocks a door now unlocks it, as the owner could directly.
