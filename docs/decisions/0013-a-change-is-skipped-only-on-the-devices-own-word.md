# 0013, A change is skipped only on the device's own word

Status: proposed, needs both founders

Records a change to `crates/totem-core/src/bus.rs` (the request path and the emit path keep a
ledger of changes per Thing), a new `crates/totem-core/src/settled.rs`, and
`AdapterContext::change_settled`. `kernel.rs` and `grant.rs` do not change.

## Problem

`totem lock` right after `totem unlock` answered "already locked" and sent nothing, while the
door was unlocked. The same happened with `close` right after `open` on a garage door. The
command line, and the routines engine before it asked for approval, compared the change with the
state the hub holds. That state is the device's last report, and a lock or garage door reports
its new state only after it has moved: until then the hub still holds the old one, even after
the device has answered the change.

## Options

1. **Never skip anything.** Simple and safe. But a routine that locks the door every night would
   ask the owner every night although the door is locked.
2. **Skip on the hub's state, as before.** Wrong while a change is on its way. Rejected.
3. **Skip only when the hub's state is the device's own word.** Chosen: the bus already sees every
   change sent to a Thing and every report it makes, so it can say when the two agree.

## Chosen

- A command from `totem` (and the app) to a lock, garage door, cover, valve or the alarm is
  always sent. The hub's state is never a reason not to send it; the device has the last word.
- The bus keeps, per Thing, the changes delivered to it that no report of the Thing has shown
  since. A report shows a change when every field the change sets is in it with the same value.
  A Thing with none is *settled* (`EventBus::change_settled`, `AdapterContext::change_settled`).
  A change still waiting for approval has not reached the device, so it makes nothing stale: a
  routine that locks and then unlocks the door is not asked to lock a locked door while its
  unlock waits.
- A change counts as delivered from the moment it is handed to the Thing's integration, so a
  report it makes while still answering (HomeKit accessories are read again before the answer)
  shows it. When a report shows a change, it also settles every earlier change that set only
  fields that change set again: the device was told those last, and shows them.
- A change a routine or scene would ask a person for is not asked only when the Thing is settled
  and its state already shows the change. Otherwise it is asked.
- A change whose fields the device's reports never carry (`{"action": "close"}`) is never shown,
  so the Thing stays unsettled after it: the answer is always to ask or send again, never to skip.

The same rule holds for any future skip of a change to an everyday device: only when the Thing is
settled, and the answer says it was already so.

## What it costs

- One small map entry per Thing with a change in flight or unconfirmed, at most 16 changes each,
  dropped when the Thing's reports catch up. A Thing that never reports what it was asked for
  keeps its entry until it does.
- A routine that locks a door the owner just unlocked asks the owner, even when the door turns out
  to be locked by then. That is the point.
