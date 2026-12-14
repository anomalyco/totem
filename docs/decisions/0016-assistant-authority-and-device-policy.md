# 0016, An assistant's authority ends at the hub's device policy

Status: proposed, needs both founders

Records the grant and delivery rules in `crates/wrath-core/src/kernel.rs` and
`crates/wrath-core/src/grant.rs`, and their use by `household.rs`, `safety.rs` and the bus.

## Problem

A plug may power a lamp or a freezer. Either can accept the same switch command.
A single Thing can also offer an everyday command alongside one that makes it
critical. Choosing a different schema, asking a routine to act or using a client
other than the assistant must not lower the protection. A manual change must
survive the next automation tick. A broad home read must not disclose private
integration details.

## Options

1. **Filter the assistant's tools.** Another client or a routine could send the
   same request straight to the bus. A cached tool description would become an
   authority over a live household decision.
2. **Add an exception to each integration and each role.** Every spelling of a
   command would have to agree, including after someone replaces a device.
3. **Decide once at the hub, for the whole Thing.** Chosen. The host supplies the
   home rules. Preview, dispatch and replay use the same pure decision and the
   live bus checks again before dispatch after approval.

## Chosen

- A household agent is an `LlmAgent`, an `Agent` subscriber and subject to
  `CriticalRule::Never`. It cannot approve, mount, register schemas or spawn
  adapters, even with a matching grant. Delegating access intersects the
  parent's authority and preserves its denials and revocation.
- Take the greater of the Thing's intrinsic hazard and the owner's protected
  load assignment. Protection cannot downgrade a critical device. An assistant
  cannot act on a critical Thing, even through a deputy. A protected load needs
  an explicit request for owner approval. Untrusted ancestry blocks assistant
  changes and approval requests, not ordinary deterministic sensor routines.
- Host-attested physical control starts a five-minute lease on the Thing.
  Polls and command echoes do not renew it. Automation and assistants yield.
  Only an exact host-configured emergency command from the named adapter,
  without assistant or untrusted ancestry, can take the emergency exception.
  Device bounds may tighten the host's ranges. The hub enforces them on the
  request in native units.
- Reading system status outside `/system/bus` requires a matching exact schema
  and a scoped status grant. Explicit denials still win. Both live and retained
  deliveries to agent subscribers project status down to identity, state and
  timing. Layout changes invalidate scoped directories without broadcasting
  device names, paths or room assignments.

## What it costs

The hub keeps bounded observations by Thing, including revisions, leases and
reported limits. A full policy ledger refuses new changes rather than skipping
checks. The host must describe new command families and adapters must identify
real manual input. Clients rebuild their scoped view after a stream gap or a
policy change. During that rebuild the last view can label events, but cannot
resolve a new command. Ordinary retained readings update that view locally.
