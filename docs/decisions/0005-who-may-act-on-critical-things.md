# 0005, Who may act on Critical Things, whatever their grants say

Status: proposed, needs both founders

Records a change to `crates/totem-core/src/kernel.rs` and `crates/totem-core/src/grant.rs`
(`CriticalRule`, `GrantTable::set_critical_rule`).

## Problem

The household promise (`docs/security.md`): the owner and admins do everything; family
members control devices but need the owner's approval for locks, garage doors, covers, valves
and the alarm; guests and assistants never touch those. Every one of those devices uses a
`SafetyClass::Critical` schema.

The roles tried to keep the promise with grants matched by schema family name (`Ask` for
`lock`, `cover`, `alarm`, `security`; `Deny` for guests and agents). That broke three ways:

- The alarm's real request schemas are `alarm.control@1` and `security_system.request@1`,
  whose families are neither `alarm` nor `security`. A family member's broad `Allow` won and
  the alarm armed and disarmed with no approval. Any new Critical schema has the same hole.
- After a restart the hub pins a copy of each broad `Allow` to every device a person could use
  before (so a restart does not take access away). A grant pinned to a Thing is more specific
  than any schema-pattern `Ask`, so the pinned `Allow` won over the family `Ask`.
- The newly-mounted protection turns the owner's own broad `Allow` into an `Ask` for any new
  Critical Thing. The owner cannot approve their own request, so the owner was shut out of a
  lock or cover they had just added until the next restart. Admins were shut out the same way
  for every device that appeared after their token.

## Options

1. **Fix the schema names in the role grants.** Fixes the alarm today, not the next
   integration's Critical schema, and not the pinned copies. Rejected.
2. **A grant constraint ("ask on Critical").** Visible in the grant table, but grants are
   minted once and persisted: every token already handed out would keep the hole until it is
   minted again. Rejected.
3. **A rule per principal, set by the host from the person's role, applied after the grants
   choose a winner.** Chosen.

## Chosen

Option 3. `CriticalRule` has three values, set only by the host through
`GrantTable::set_critical_rule` (kernel input `SetCriticalRule`); no grant, manifest or API call
can set it:

- `Owner`: the newly-mounted protection does not apply to its `Request`, `Receive` and
  `Approve`. The hub gives it to its own principal and to every admin.
- `AskFirst`: every `Request` on a Critical schema that its grants allow becomes an `Ask`
  (reason `CriticalAskFirst`), whatever grant won, pinned or not. It may never `Approve`
  anything (`DenyReason::NotAnApprover`). The hub gives it to family members and to the
  routines engine, so an unlock by a routine waits for a person too.
- `Never`: every `Request` on a Critical schema is refused (`DenyReason::CriticalRefused`),
  and it may never `Approve`. The hub gives it to guests and assistants.

The rule is checked in `evaluate_single`, so it also holds for every ancestor in a delegation
chain. A principal without a rule keeps the plain grant decision. Grants still decide
everything else, and an explicit `Deny` still wins.

Because the hub sets the rule from each person's stored role at start and when a token is
first used, tokens handed out before this change get it too, with no new minting.

## What it costs

- A second source of authority beside the grant table, as in decision 0002: what a person may
  do with a Critical Thing is the grants plus the rule the host set. An audit has to read both.
- The rule follows `SafetyClass::Critical`, which some integrations also give to things that
  are not doors or alarms (a 3D printer, an EV charger, a backup restore). A family member now
  asks for those too. That is the safe direction; an integration that over-marks can be
  corrected in its schema.
- An admin is trusted like the owner with Critical Things, newly added ones included. The
  household promise already says so; the core now relies on the host to give `Owner` only to
  the owner and admins.
