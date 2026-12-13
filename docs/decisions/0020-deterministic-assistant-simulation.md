# 0020: Exercise the assistant against the deterministic kernel

Status: Proposed

## Problem

The HTTP tests cover a real hub but cannot advance a week in one step or
replay an interleaving with the same identities. A second planner in a test
would only show that the test agrees with itself.

## Choice

Keep the simulation on the existing isolated `KernelState`. Extract the
pre-dispatch calculation so previews and submitted requests share ancestry,
grant, budget and safety decisions. Both preview paths check correlation
reuse, handler availability, pending capacity and duplicate approvals.
A preview at virtual time ignores entries the next step would expire,
without consuming a slot or sweeping state. Only live queues can apply
backpressure. Expose receipt consumption on the pure
ledger, including the original path, settings and post-change revision. A
simulated restore checks that revision in the same single-owner turn as
dispatch and uses the previous setting's confirmed revision for the next.

The caller supplies virtual time and identities. Transport, sensors and
device acknowledgements can be replaced; policy, routing, shadow evaluation,
replay, MCP dispatch and event projection run production code. Assertions
observe deliveries, tickets, wire bytes and independent fixture history.

## Cost

The in-memory harness must keep its fixture schemas and transport vocabulary
current. It cannot prove network cancellation or concurrent bus scheduling.
Those stay covered by the real hub tests. Nothing here creates a new grant,
changes live session checks or permits an assistant to move a cover.