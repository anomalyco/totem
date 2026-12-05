# 0007, Untrusted content marks the request it causes, not the one who read it

Status: proposed, needs both founders

Records a change to `crates/totem-core/src/kernel.rs` (`enforce_causality_and_provenance`,
`principal_base_provenance`, the fan-out, retained replay and response decisions,
`KernelState`) and `crates/totem-core/src/bus.rs`, and the matching change in
`crates/totem-mcp/src/server.rs`.

## Problem

The hub marks an event `tainted_by_external` when it comes from something that talks to the
outside world (a network device, a webhook, a calendar feed) or follows from one. The aim
(Invariant 9): an assistant can never unlock a door on the strength of something it read.

The core kept that mark on the principal as well. Any non-Human principal that was delivered a
marked event (a read of the device list, an answer from a device, an answer that a device
failed) joined a set of "tainted sessions", every later event it sent was marked, and the set
was cleared only by a person through an API no client used, or by a restart. The assistant
server kept a second copy of the same idea: after the first marked answer it sent every later
request as caused by it.

Every assistant reads before it acts, and every everyday integration on the network marks what
it reports, so the first read or the first answer locked the `agent` role out of everything
its `deny_tainted_llm` grants allow, until the hub restarted. Integrations were hit the same
way: the configuration integration, after serving one marked read, marked every later answer to
everyone.

## Options

1. **Keep the sticky mark and add a way to clear it.** Every assistant would need clearing
   after every read; nothing would be protected by a mark that is always cleared. Rejected.
2. **Stop reads from marking, keep answers marking.** An assistant still locks itself out with
   its first failed or successful action on a network device. Rejected.
3. **The mark belongs to an event and to what it causes, never to who received it.** Chosen.

## Chosen

Option 3. The core stamps each event's provenance from the sender's registered kind and from
its causal parent (`caused_by`) only. A request that names a marked event as its cause, a
routine or scene step that follows one, and anything further down the chain stay marked; a
cause the hub no longer knows still counts as marked. Delivering an event, replaying retained
state or answering a request marks nobody. The assistant server sends a request's cause only
when the assistant names one.

What keeps the promise where it matters is unchanged:

- An assistant never reaches a lock, garage door, cover, valve or alarm: the `agent` role's
  `CriticalRule` is `Never` (decision 0005) and its grants allow only everyday families.
- Nothing an assistant caused can approve anything: every event an `LlmAgent` sends is stamped
  LLM-derived, the stamp follows the causal chain, and an LLM-derived or marked approval is
  refused.
- An action that follows from untrusted content stays marked through the routines and scenes
  it triggers, and `deny_tainted_llm` refuses an assistant's request that does.

## What it costs

- An assistant that read untrusted text and then sends a request without naming that text as
  its cause is judged on the request alone. The hub cannot see inside the assistant, so the
  sticky mark never knew either; it only refused everything. The protection for the devices
  that matter never rested on the mark, but on the role and on approvals.
- `EventBus::is_session_tainted`, `EventBus::clear_session_taint` and the kernel's
  `ClearSessionTaint` input are gone; nothing outside tests used them.
