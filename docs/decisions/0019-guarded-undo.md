# 0019, Undo is a new guarded change

Status: proposed, needs both founders

## Problem

The hub may hear an answer before a motor stops. A scene can write two
settings to the same light, and someone may use a wall control between the
scene and its undo. A cached device list cannot establish what changed or
who changed it.

## Options

1. Let a client remember old settings and send them back. This trusts a stale
   view and leaves a gap between checking a revision and sending a change.
2. Use the bus change ledger for capture, confirmation and dispatch. Chosen.

## Decision

For an assistant's normal, reversible absolute settings, capture the settled
retained scalar before dispatch. Group settings by the request the hub
authorized the deputy to answer, never by an arbitrary causal parent. Only a
matching device report caused by that exact command confirms the setting.
An answer alone, an independent poll and an equal value reported by a person
are not confirmations.

A receipt freezes confirmed targets and the earliest of their five-minute
deadlines. The token is opaque, single-use, local to this boot and bound to
the acting principal, grant epoch and target scope. The hub retains at most
1,024 target snapshots. A retry can discover a late confirmation but cannot
extend its deadline.

Claim all targets together. Compare each target's identity and revision
again when reserving the restore, under the same bus ledger guard as physical
reports. Apply today's access, range, hazard, override and rate checks. Never
raise an approval from an undo. Each subsequent setting must compare against
the confirmed revision of the preceding restore. A changed target is skipped
without stopping other targets.

## Cost

Undo is best effort across devices. It cannot roll back physical operations
already sent. A lost answer, independent report, changed grant or exhausted
budget may leave settings unrestored. Report unconfirmed restores separately
from changes skipped because the device was modified.
