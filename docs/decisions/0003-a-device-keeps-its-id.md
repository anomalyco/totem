# 0003, A device keeps its id across restarts

Status: proposed, needs both founders

Records the change to `crates/totem-core/src/kernel.rs` and `crates/totem-core/src/path.rs`
(2026-12-05) that makes a Thing's identity survive its owner stopping and starting, and a hub
restart.

## Problem

The API documents a device's id as "stable across renames and moves", and a `ThingId` as
immutable. In practice every hub restart gave every device a new id: the path tree minted a
fresh `ThingId` on every mount, and the state store skipped every mount owned by an Adapter,
which is every device an integration has. So an id a client saved, an access rule pinned to a
device, and anything else that named a device by id stopped matching after a restart, with
no message. Turning an integration off and on would have done the same once its devices were
unmounted on the way.

## Options

1. **Keep minting, and map old ids to new ones at start-up.** The restore code already tried
   this for the few mounts it persisted. It needs the old mount to be re-created before its
   owner starts, which leaves a stopped integration's devices listed and uncontrollable, and
   every client still sees new ids. Rejected.
2. **Let each integration choose an id for its devices** (from a serial number or a MAC
   address). The right answer for hardware that reports one, but most integrations name a
   device only by what a person typed, and an Adapter choosing its own `ThingId` could claim
   another's. Rejected for now; it can come on top of option 3.
3. **A Thing's identity is its owner plus its primary path, remembered by the core.** Chosen.

## Chosen

Option 3:

- `KernelPathState` keeps, per primary path, the identity it last had: the `ThingId`, its
  owner, and when it was first mounted there (`KnownThing`). Unmounting keeps it.
- `register_known` (used by `PathTree::register*` and `KernelInput::MountThing`) gives a path
  back the identity it had when the same owner mounts it again and that Thing has no mount
  left, with its first mount time. Otherwise it mints a new identity as before.
- Another owner never inherits an identity: its registration mints a new one, which then
  replaces the remembered one.
- Renaming a path moves its identity to the new path. Replacing the hardware
  (`replace_hardware`) makes the new identity the remembered one, so a replaced device never
  comes back as the old one.
- `forget_owned_by` drops the identities of an owner's unmounted Things. The hub calls it
  when an integration is removed, so adding it again makes new devices.
- `PathTree` hands every change of a remembered identity to an `IdentityJournal`, in order;
  the hub's state store keeps them in `thing_identities` and loads them before anything
  mounts. Identities kept in the older `thing_mounts` table are carried over once. The
  table is in `state.db`, so a backup and restore keeps the ids.

What this means for a person: a device keeps its id through a restart, a crash, turning its
integration off and on, a change to its integration's settings, and a backup restored on
the same or another hub. A device removed from its integration's list and later added back
under the same name, in the same integration, is the same device again, with its id; its
room and routines follow its path the same way. A device renamed in its integration's
settings has a new path, and so a new id. Removing the whole integration forgets its
devices.

## What it costs

- Invariant 1 used to read "a later registration at the same path always mints a fresh
  identity". It now holds per owner: the same owner at the same path is the same Thing. A
  grant pinned to a device follows it when it is removed and added back under the same name;
  a person who means "new hardware here" has to remove the integration, or the integration
  has to call `replace_hardware`, as Z-Wave, Matter and MQTT already do when they detect it.
- A Thing that comes back keeps its first mount time, so the newly-mounted protection (H3)
  treats it as it did before it went: a broad `Allow` written after a lock first appeared
  still applies when the lock's integration restarts, and one written before it still asks.
  Without this every settings change would make every lock "new" to every existing grant.
- The core keeps one record per path a device ever had until it is forgotten. The list grows
  only with paths a person created, and removing an integration empties its part.
- `/system/bus` is mounted before the store opens and still gets a new id per start; it is
  the hub's own Thing, not a device.
