# 0022: Keep device mounts across restarts and let their owners claim them

Status: proposed, amends [0003, A device keeps its id across restarts](0003-a-device-keeps-its-id.md)

## Problem

A saved id still names the same lamp after a restart, but the lamp disappears from the
home until its Adapter finds it again. A bridge that is slow to answer, a sleeping sensor
and a device the person removed all look the same. A routine cannot even resolve the path.

## Options

1. **Keep only the identity**, as in 0003. The first view of the home depends on which
   Adapters have answered so far. A device that is offline may be missing for days.
2. **Restore every mount as ready.** This is the risk behind rejecting option 1 in 0003.
   An Adapter listening on a whole subtree could take a request for a device it has never
   seen on this run. A removed device could stay listed forever.
3. **Keep the mount and require a fresh claim.** Chosen.

## Decision

Keep the owner, primary path, aliases and schemas of each device in `thing_mounts`.
Restore the remembered identities first, then their mounts. At `t = 0 ms`, before the
Adapters start, a saved device already has its path and its exact `ThingId`. There is
no mapping to a new id. The hub leaves `/system` and `/adapters` to their owners.
An old mount with no owner keeps its identity until someone registers that path again.

A restored Thing starts unclaimed (`is_claimed` is false). Registering the same primary path under the same
owner claims it and refreshes both lists of schemas in place. Stopping or losing that
Adapter clears its claims. The claim lives only for this run. It says who can take a
request. The device's own `availability@1` says whether it can be reached.

## Consequences

An explicit unmount removes the saved mount. Turning off an integration retires its
mounts but keeps the ids. Removing it also forgets the ids. A normal shutdown does
neither. A device the hub has never saved appears on its first registration.

After a complete, authoritative listing, an Adapter can call `inventory_complete()`.
This removes only its own unclaimed Things and their retained state. A device already
claimed on this run needs an explicit unmount if it later disappears. A timeout, a
partial listing or silence on the network is never evidence of removal.

## Security and safety

Requests pass the usual validation, permission checks and rate limits first. An admitted
request for an unclaimed Thing then returns `NoRoute`, even if a matching handler is
listening. It never waits for approval or joins a queue for later delivery.
Another owner cannot claim the path. An alias cannot stand in for the primary path.

Restoring the primary mount sets `created_at` to `known.since`. A broad grant written
before a Critical device first appeared still meets the newly mounted protection.
Restoring the home creates no new grants pinned to that device. Protected loads keep
their protection by id, and replacing hardware still gives it a new id.
