# 0012, A change waits for approval once, and shows what it is

Status: proposed, needs both founders

Records a change to `crates/totem-core/src/kernel.rs` (`same_change_waiting`,
`ALREADY_WAITING_FOR_APPROVAL`, `KernelState::step_request`, `approval_audit_payload`) and
`crates/totem-core/src/bus.rs` (the request path, `EventBus::pending_ask_payload`, the audit
event of an answer).

## Problem

A routine's or scene's request held for a person could not be allowed from `totem approvals`:
the approval announcement (`grant.ask@1`) carries a hash of the request, not the request, and the
server only knew the payload of requests it had received itself over HTTP. A person could deny
it, never allow it. A routine that ran twice while its first request waited raised a second
approval for the same change; allowing both would have sent it twice.

## Options

For what a person sees:

1. **Put the payload in `grant.ask@1`.** Every subscriber to approvals would read every held
   payload, and the type is shared with the app, so every client changes. Rejected.
2. **The bus keeps the held payload and hands it, by approval id, to a session whose scope covers
   the Thing.** Chosen. The server shows it only when it hashes to the approval's `payload_hash`,
   so a person reads exactly what they allow.

For the same change asked again:

1. **Merge the second request into the first approval.** One answer would release two requests.
   Rejected.
2. **Refuse the second request at once while the first waits.** Chosen.

## Chosen

- `EventBus::pending_ask_payload` (and `AdapterContext::pending_ask_payload`) return the payload
  of a held request while it is held.
- When a request would be held and the same principal already has a held request on the same
  Thing, schema and payload, the new one is refused with `ALREADY_WAITING_FOR_APPROVAL`, in the
  pure core and in the bus alike. No second approval is raised; the first one is the one to answer.

- The audit event of an answer (`grant.approved@1`, `grant.denied@1`) also says who asked
  (`requested_by`) and who answered (`approved_by`), so activity can say who allowed what and
  when, not only that something was allowed.

Nothing else about holding changes: a held request still expires at its own deadline, is consumed
by its one answer, and is gone after a restart.

## What it costs

- A second identical request is refused rather than waiting, so its sender reads a refusal even
  though the change may still happen through the first one. The words say so.
- The bus keeps one more copy of each held payload, bounded by the per-principal cap on held
  requests.
