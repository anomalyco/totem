# Core primitives (working draft)

Status: draft, will change as research lands. Judged against [PRINCIPLES.md](../PRINCIPLES.md).

The test for every primitive: could you build a smart home, a car dashboard, a bank-feed
budget app, a robot controller, a monitoring system like Zabbix and a Zapier clone on it,
without adding anything to the core? If one of those needs a special case, the primitives
are wrong.

## The six primitives

| Primitive | What it is | What it is not |
| --- | --- | --- |
| **Event** | An immutable fact: id, source path, type, time, payload, and the id of the event that caused it. | Not state. State is derived from events. |
| **Path** | A name in one tree, e.g. `/home/hue/bridge-1/light-3`, backed by a stable id that never changes. Every thing, adapter, person and agent has one. | Not a fixed device type, and not the identity: renaming or moving a path keeps the id, so routes, grants and history survive. |
| **Schema** | A named, versioned payload shape, e.g. `brightness@1`, `transaction@1`. Things advertise which schemas they emit and accept. | Not a class hierarchy. A thing is just the set of schemas it speaks. |
| **Adapter** | Something with inputs (events it consumes) and outputs (events it emits). It can own a subtree of paths and start child adapters. | Not a special kind of code. Protocols, storage, the HTTP API, MCP, the flow engine and UIs are all adapters. |
| **Route** | A standing subscription: "events matching this pattern go to that adapter". | Not a flow. Flows are built from routes. |
| **Grant** | Permission for a principal (any path) to emit, receive or request on a pattern of paths and schemas. | Not optional. The bus checks every event against grants. |

The core is only what holds these together: the path tree, the bus that routes events,
the schema registry, grant checks, and a supervisor that starts and restarts adapters.
It stores nothing (principle 8).

## How the hard cases reduce to these

- **Commands vs state.** A command is a `request` event; the adapter answers with a
  confirmation event that caused-by links back (ioBroker's ack flag, generalised). So
  "turn the light on" and "the light is on" are two different events, never confused.
- **Push vs pull.** A poller is an adapter that turns a clock tick into a fetch and emits the
  same events a push source would. Flows can't tell the difference (principle 5).
- **Adapters on adapters.** A Hue adapter owns `/home/hue`, starts a bridge adapter per
  bridge, which owns one path per light. A transform adapter (unit conversion,
  renaming, a "virtual light" grouping three lights) subscribes to one subtree and emits
  under another. Stacking is just adapters routing to adapters.
- **Flows.** A flow is data: routes plus a transform. The flow engine is an adapter that
  reads flow definitions and runs them. Zapier-style triggers and actions are routes in
  and request events out.
- **Storage and history.** A recorder adapter has a route for everything and answers
  query requests. Remove it and the system is purely real-time.
- **Current state.** Also an adapter (a cache of the last event per path and schema), so
  "the server knows nothing" stays true unless you install it. (Open: ship it by default.)
- **APIs and agents.** The HTTP API, MCP and the CLI are adapters that translate their
  protocol into events and requests, so they all see exactly the same system. An agent is
  a principal with grants, like any adapter.
- **Time.** A clock adapter emits ticks; schedules are routes on ticks.
- **Video and other big streams.** The event carries a handle to an out-of-band stream; the
  bus never carries the bytes.
- **Many Totems.** A federation adapter bridges two buses, mapping paths across them.
  Hub plus edge nodes is the same thing.

## Examples

- **Car:** a Tesla adapter owns `/cars/model-y`, emits `battery@1` and `location@1`, and
  accepts `lock.request@1`. Nothing car-specific exists in the core.
- **Bank feed:** a poller emits `transaction@1` under `/money/checking`. A budget flow
  routes those to a notification adapter.
- **LLM:** an adapter that subscribes to events it is granted and emits request events,
  with every one logged, so "it drives things for you" is just another principal.

## Invariants on the six (from the first break-test)

A break-test across the six benchmark apps found no need for a seventh primitive, but
six failure modes that the definitions above must close. These are now part of the draft.

1. **Identity is not the path.** Every thing has an immutable id (ULID plus a generation
   counter). Paths are mutable mounts on that id, and one thing can have several
   (`/adapters/hue/...` and `/rooms/kitchen/...`). Grants, routes and history pin to the id,
   so swapping a bulb or reusing a slot never silently hands old grants to a new device.
2. **Events carry a causality envelope.** `trace_id`, `caused_by`, a hop count the bus
   decrements and enforces, and the ids of buses already visited (for federation). This stops
   multi-hop loops without the core storing anything.
3. **Grants can rate-limit.** A grant can carry a cooldown or max rate (for example one request
   per 5 minutes on `/home/hvac/**`), so an oscillating flow or agent can't wreck hardware.
4. **Routes carry a delivery class.** `latest` (drop old, never block: sensors, robot IMUs) or
   `reliable` (at least once with an idempotency key: bank transactions, audit). 
5. **Retained schemas close the boot race.** A schema can be marked `retained`; the bus keeps
   only the latest event per (id, schema) in memory and hands it to new subscribers. It is
   never written to disk, so the core still stores nothing. This replaces the "last-value
   cache adapter" decision below.
6. **Requests have deadlines and the bus answers failures.** Request events carry a
   `correlation_id` and `deadline_ms`; the bus itself emits `request.rejected` with
   `no_route`, `denied` or `timeout`, so callers can tell "nobody owns this" from "it crashed"
   from "still unlocking".
7. **Grants cover the sandbox, not just the bus.** An adapter's grants also set its network
   egress (domains, CIDRs), USB/BLE/mDNS handles and filesystem. A bulb adapter can't
   port-scan the LAN.
8. **Grants are allow, deny or ask.** `ask` suspends the request until a human principal
   approves it. Delegation is monotonic: an adapter can only grant its children a subset of
   its own grants.
9. **Events carry provenance.** `human`, `adapter`, `external_untrusted` or `llm_derived`,
   inherited along `caused_by`. Physical-safety grants (locks, garage, HVAC) can refuse
   `llm_derived` requests whose causes include `external_untrusted` input. This is the main
   defence against prompt injection through a calendar title or a BLE device name.
10. **Stream handles are short-lived capabilities.** A video or audio handle in an event is a
    token bound to the grant's epoch, checked by the stream proxy, so revoking a grant kills
    a live stream.
11. **Sensitive schemas are ephemeral.** A schema can be marked `ephemeral` (PIN codes,
    auth handshakes, precise location if the user chooses). The bus never delivers ephemeral
    events to storage or LLM adapters, even ones subscribed to `/**`.

## Decisions so far

1. **Stable ids.** Every path is backed by a stable id. Paths are names for people and agents;
   ids are what events, routes, grants and history point at, so a rename or a move breaks
   nothing. Replacing hardware mints a new id unless the user explicitly migrates the old one,
   so a new device never inherits an old device's grants. Ids are UUIDv7 or ULID: 128-bit
   and time-sortable. (Decided with Ryan.)
2. **Last values: retained schemas in bus memory** (invariant 5). Full history and any
   persistent cache stay removable adapters.
3. **Grant enforcement and a small fail-closed grant cache live in the core; policy lives in an adapter.** The bus must check every
   event, so the check is core and fast. Who gets which grants (rules, asking the user,
   agent approval) is decided by a policy adapter that writes grants. If the policy adapter
   crashes or is removed, the core keeps enforcing the last compiled grant table and fails
   closed on `ask` and unknowns. The policy adapter can never raise its own grants; only the
   root human principal can.
4. **Request/response uses events.** A request is an event with a correlation id and the
   answer is an event caused by it. No separate call primitive; timeouts are a property of
   the request.
5. **Schema evolution: both.** The major version is in the name (`brightness@1`), and
   translation adapters map between majors so old flows keep working.

6. **Credentials: break the exfiltration triangle** (proposed, pending the security
   red-team). No untrusted adapter may hold raw secret material and have internet egress at
   the same time.
   - **Default, opaque handles:** the adapter only sees a handle such as
     `secret://tesla_oauth`. The supervisor's egress boundary (which invariant 7 already
     requires) injects short-lived tokens only for the manifest's allowed hosts, strips auth on
     cross-host redirects, and redacts secrets from responses and errors. A compromised
     update can't steal the refresh token.
   - **Escape hatch, sealed secret:** local binary protocols (Zigbee or Matter keys, local AES or
     HMAC framing) declare `secret_mode: direct`, which is flagged at install and in the
     capability-diff gate, and must have no internet egress (LAN, local CIDR or radio only).
   - **Cloud APIs that sign request bodies** (HMAC, SigV4, DPoP) use signing operations
     offered by the egress broker, so the key still never enters the adapter.
   - Sealing (OS keychain, TPM, age) and OAuth refresh live in a removable vault adapter. The
     core never holds or routes a secret (principle 8).

## Open questions

1. What is the smallest grant pattern language that is still enough? (Path globs plus schema
   names is the starting point.)
