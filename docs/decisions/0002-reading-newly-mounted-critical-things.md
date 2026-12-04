# 0002, Who may read a Critical Thing that appears after their grants

Status: proposed, needs both founders

Records the change in commits `150ee05` and `2fc6615` (2026-12-03) to
`crates/totem-core/src/kernel.rs` and `crates/totem-core/src/grant.rs`.

## Problem

A broad `Allow` written before a `SafetyClass::Critical` Thing (a lock, a garage door, an
alarm) existed must not let anyone act on that Thing without a person deciding first. The
core enforces this as the newly-mounted protection (H3): an unpinned `Allow` that matches a
Thing mounted after the grant downgrades to `Ask`, or to `Deny` when no approval handler runs.

Before this change the protection applied to every action and every principal, with two
results nobody wanted:

- The owner adapter of a new Critical Thing could not publish its first state. Its `Emit`
  grant predates the Thing, so the emit became an `Ask`, and an emit cannot wait for an
  approval: the state was dropped.
- The routines engine starts before the integrations mount their devices, so every lock and
  alarm is newly mounted to its grants. A `Receive` is a delivery and cannot wait for an
  approval either, so the `Ask` was a silent `Deny`: "when the front door unlocks" never fired
  and "only if the garage is closed" never held. The hub's owner could not see a new lock in
  the app for the same reason.

## Options

1. **Leave it.** Routines on locks and alarms do not work, and an owner never sees a new
   Critical Thing until a grant is rewritten. Rejected.
2. **Exempt every `Receive` from the protection.** Tried first (`150ee05`). It fixes routines,
   but lets every principal with a broad read grant, members and agents included, read a new
   alarm with no approval, which the household rules forbid. Rejected (`2fc6615`).
3. **Exempt the owner adapter's own reports, and let the host name the principals whose reads
   follow new Critical Things.** Chosen.
4. **Write a pinned grant for each new Critical Thing as it mounts.** Needs a component that
   watches mounts and mints grants with root authority, a new privileged path, and the grant
   table grows with every device. Rejected.

## Chosen

Option 3:

- To its owner a Thing is never newly mounted. In `decide_emit`, a `Fact` or `Response` whose
  emitter is the Thing's registered owner is evaluated as if the Thing had always existed.
  Its `Emit` grant must still match; `Deny` grants, tainted provenance and hop limits still
  apply; the owner-fact rule still refuses every other emitter.
- `GrantTable::allow_reading_new_critical(principal)` (kernel input
  `AllowReadingNewCritical`) adds a principal to a host-only set. For a principal in the set,
  a `Receive` of a newly mounted Critical Thing follows its grant (whose own `follow_new` still
  applies). `Request`, `Emit`, `Mount`, `Approve` and `RegisterSchema` keep the protection for
  everyone: an unlock from a routine still waits for a person. The decision is the pure
  function `kernel::critical_protects(action, safety, reads_new_critical)`.
- No grant, manifest or API call can add to the set. The hub adds its routines engine and the
  root principal (the owner); the SDK test harness adds its root observer the same way.

## What it costs

- A second source of read authority beside grants. Who reads new Critical Things is no longer
  visible in the grant table alone: it is the grants plus a list the host builds at start-up,
  and an audit of reads has to look at both.
- The routines engine, and the owner's sessions, read every new lock and alarm the moment it
  appears. A compromised routines engine learns their state without an approval; it still
  cannot act on them.
- Members and agents still cannot read a new Critical Thing under a broad grant: a delivery
  cannot wait for an approval, so they see it only once a grant pinned to that Thing exists.
- The owner-report exemption rests on the registered owner being right; the owner-fact rule
  (`crates/totem-core/tests/owner_fact_rule.rs`) is what keeps that true.
