# Rules for adding anything to Totem

[PRINCIPLES.md](PRINCIPLES.md) says what Totem is. This file says how every new feature,
adapter, doc or line of source gets added, so the core stays small and anything can be
built on it. The primitives referred to here are in
[research/PRIMITIVES.md](research/PRIMITIVES.md): Event, Path, Schema, Adapter, Route, Grant.

## Where does a new feature go?

Walk these questions in order and stop at the first "yes".

1. **Can it be built from existing adapters, routes and schemas?** Then it's a flow or
   config, not new code.
2. **Can it be built as a new adapter?** Then it's an adapter. This is the answer almost
   every time: devices, protocols, cloud accounts, storage, APIs, UIs, automation engines,
   agents.
3. **Does it need a new kind of data?** Add a schema. Never a new type in the core.
4. **Does it need the core to change?** Only allowed when the six primitives can't express
   it. Write a decision record first (below) showing what you tried with adapters and why
   it failed. A core change must help every adapter, not one device or one vendor.

## Rules for every feature

1. **Adapter first.** Built-in adapters use exactly the same public adapter API as third-party
   ones. No private hooks, no "internal" shortcuts.
2. **Removable, but never locked out.** Any adapter, including the ones installed by default,
   can be removed without breaking the core or unrelated adapters. Removing the policy
   adapter makes the core fail closed, not open. Removing every network and UI adapter still
   leaves a local recovery path to reconfigure the system.
3. **Act through requests.** To change something, emit a request event; the owner answers
   with a confirmation event. Nothing writes another adapter's state directly.
4. **Everything is observable, except what must not be kept.** If a feature does something, it
   emits an event saying so. Secrets never travel as events at all; they stay in the adapter
   or the vault. `ephemeral` schemas are live-only and never reach storage; `private` schemas
   never reach an LLM unless a grant names them. Both hold even for subscribers to everything.
5. **Push or pull is hidden.** Flows and other adapters can never tell whether data was
   pushed or polled.
6. **The core stores nothing.** Persistence, history and caches are adapters.
7. **Permissions are grants, on and off the bus.** An adapter's manifest declares its bus
   grants (paths, schemas) and its sandbox capabilities (network egress, USB, radios, mDNS,
   storage). Child adapters get at most a subset of their parent's grants. Users and agents
   get grants too. No feature bypasses the grant check.
   No hand-written endpoint that only one client can use.
9. **No device words in the core.** "Light", "car", "thermostat" belong in schemas and
   adapters, never in core source.
10. **Same words everywhere.** Adapter, flow, thing, event, path, schema, route, grant. Not
    plugin, integration, entity or device.
11. **Clean room.** Never copy code from another project. Cite what you learned from.
12. **Public by default.** No secrets, local paths or private conversations in the repo.

## Decision records

Anything that changes the core, a primitive, or one of these rules gets a short decision
record in `docs/decisions/NNNN-title.md`: the problem, the options considered, what was
chosen and why, and what it costs. Both founders sign off before it merges.

## Enforcing it in the source

When code starts, these rules become checks, not just docs:

- The core crate has no dependency on any adapter crate.
- Built-in adapters compile against the public adapter API only.
- A lint fails if device words (from a maintained list) appear in core source.
- Every API, MCP and CLI surface is generated; CI fails if the generated code is stale.
- Every adapter ships a manifest with its schemas, grants and sandbox capabilities; CI rejects
  one without it.
- A capability-diff gate flags any adapter update that asks for wider grants than its previous
  version, so reviewers only look at what changed.
