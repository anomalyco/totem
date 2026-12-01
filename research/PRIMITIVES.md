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

## Decisions so far

1. **Stable ids.** Every path is backed by a stable id. Paths are names for people and agents;
   ids are what events, routes, grants and history point at, so a rename or a move breaks
   nothing. (Decided with Ryan.)
2. **Last-value cache is an adapter, installed by default.** It keeps "the server knows
   nothing" true for anyone who removes it, and the bus can hand it events cheaply. Revisit
   if benchmarks show the extra hop matters.
3. **Grant checks live in the core; policy lives in an adapter.** The bus must check every
   event, so the check is core and fast. Who gets which grants (rules, asking the user,
   agent approval) is decided by a policy adapter that writes grants.
4. **Request/response uses events.** A request is an event with a correlation id and the
   answer is an event caused by it. No separate call primitive; timeouts are a property of
   the request.
5. **Schema evolution: both.** The major version is in the name (`brightness@1`), and
   translation adapters map between majors so old flows keep working.

## Open questions

1. How are ids minted across federated Totems without collisions? (Probably random
   128-bit ids, but needs checking against the federation research.)
2. What is the smallest grant pattern language that is still enough? (Path globs plus schema
   names is the starting point.)
