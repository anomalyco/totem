# 0011, One household access for every hub

Status: proposed, needs both founders

Records a change to `crates/totem-core/src/grant.rs` (`GrantTable::reads_new_critical`, read
only) and a new `crates/totem-core/src/household.rs`.

## Problem

A routine on the demo hub (`examples/simulated-home`) unlocked the simulated front door a moment
after its trigger, with no approval asked. The hub itself was right: its routines engine has the
`AskFirst` rule of decision 0005, so the same routine waited for a person there. The demo hub
built its own copy of the hub's access setup and the copy left the rule out. It also left out the
owner's rule and never let its server hold a request for a person, so no approval could ever be
asked or answered on it. Seen side by side (a hub paired to the demo hub's Apple Home bridge,
the same routine on both), it looked as if the hub had unlocked a door on expiry.

## Options

1. **Add the missing lines to the demo hub.** Fixes today's gap, not the next one. Rejected.
2. **Make the demo hub start the hub's runtime.** The demo needs no files, no vault and no
   integrations; it would become a second hub configuration to maintain. Rejected.
3. **One set of functions in the core that both call, and a test that compares them.**
   Chosen.

## Chosen

`totem_core::household` holds the access every hub gives:

- `grant_owner_access`: the owner's grants and `CriticalRule::Owner`;
- `grant_routines_engine_access`: the routines engine reads protected devices added after it
  started, asks first on every protected device (`AskFirst`) and acts for whoever asked it;
- `answer_approvals_through`: the server that serves the app and `totem approvals` holds a
  request for a person instead of refusing it.

The routines engine's own view of who manages routines and who may activate scenes is
`FlowEngineConfig::with_household`, read from the same grants. The hub and the demo hub call these
and nothing else. `household_access` reads back what a hub gave, and
`crates/totem-daemon/tests/demo_hub_access_e2e.rs` fails when the demo hub and the hub differ.

## What it costs

- The core now names the owner's grants and the routines engine's rule, which were the host's to
  choose. Any host built on the core gets the household promise by calling one function, and a
  host that wants something else has to say so in code.
- The demo hub now asks for approval like the hub. Something that used to happen at once on the
  demo (a routine unlocking the door) now waits for the owner in the app or `totem approvals`.
