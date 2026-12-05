# 0006, The owner of a Thing hears the requests sent to it

Status: proposed, needs both founders

Records a change to `crates/totem-core/src/kernel.rs` (`for_each_candidate`). Extends the
owner exemption of decision 0002 from what the owner reports to what it is asked.

## Problem

An integration's `Receive` grant is written when the integration starts, and it mounts its
devices afterwards, so every device is newly mounted compared with that grant. For a Critical
Thing the newly-mounted protection turns the grant into an `Ask`, and a delivery cannot wait
for an approval: the integration never heard any request for its own lock, cover, valve or
alarm. Whoever asked, and whatever approval they got, the answer was "no route". It only
started working after a restart, once the hub had kept the device's mount from the run before.

## Options

1. **Pin a `Receive` grant to each new Critical Thing for its owner.** Some integrations
   already do this by hand in the hub (`spawn_critical_thing_pinner`); every other integration
   would need the same, and a missed one fails silently. Rejected.
2. **To its registered owner a Thing is never newly mounted, for request delivery too.**
   Chosen.

## Chosen

Option 2. When a request is fanned out, the route of the Thing's registered owner is judged as
if the Thing had always existed. Its `Receive` grant must still match and `Deny` grants still
apply. Every other subscriber keeps the protection. Who may send the request is decided before
any delivery, by the requester's own grants, its `CriticalRule` and any approval, so this does
not let anyone act on a Thing they could not act on before.

## What it costs

- An owner hears requests for its new Critical Thing as soon as it mounts it. It mounted the
  Thing and already reports its state (decision 0002), so it learns nothing it could not
  already know.
- It rests on the registered owner being right, as decision 0002 does; the owner-fact rule
  keeps that true.
