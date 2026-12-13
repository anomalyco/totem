# 0018, Assistants may request a decision but never make one

Status: proposed, needs both founders

## Problem

The owner needs to see the exact protected change and the assistant's reason.
Disconnecting the assistant should not cancel a ticket handed to the owner.
Replaying a cached grant or treating a ticket number as authorization would let
a client release a stale request.

## Options

1. Have the assistant resubmit after a notification. This loses the binding to
   the original request and gives a client control of the decision.
2. Keep the existing suspended bus request alive at the hub. Chosen.

## Decision

`POST /v1/approvals` accepts a household agent's device id, exact request and
bounded one-line reason. Only an explicit protected-load Ask can be queued.
The server owns that wait for five minutes. The ticket contains no answer
bindings. Its reason is requester text, not a policy instruction.

The existing decision path requires an independent human administrator (or
the hub owner) with the target's approval grant. Approval consumes the Ask
once. Before release the bus rechecks the original token, grants, path,
hazard, limits, override, budget and reviewed revision. An intervening report
invalidates the request even if the reported value is the same. Denial,
expiration and a hub restart release no command. The assistant has no tool
to answer a ticket.

## Cost

The approval actor owns one bounded task per explicit wait. A missing
announcement fails closed. The owner must review a new request if the
device changed while the first decision was pending.
