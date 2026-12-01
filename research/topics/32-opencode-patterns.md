# OpenCode as the model for Totem's server, protocol and extensions

## Summary

- OpenCode is one server with one schema-defined HTTP API. The TUI is a client of it, the CLI can call any operation
  through it, and the same generated client also runs in-process for embedded hosts [8][15][38][40].
- The API is declared once as Effect `HttpApi` groups, then generated into an OpenAPI document and two clients;
  generated files are committed and CI fails when they are stale [8][14][15].
- Events are schema definitions in two durability classes: `durable` ones carry an aggregate id, sequence and
  version and may be retained; `ephemeral` ones are live-only. The public SSE feed is explicitly volatile and drops
  one slow subscriber without disturbing the bus [4][9][16][41].
- Extensions are plugins with two extension points: replayable transforms that rebuild a domain's registry, and
  runtime hooks that intercept an operation in registration order. Every registration is owned by the plugin's scope
  [22][35].
- Permissions are `{action, resource} → allow | ask | deny` rules that default to `ask`. An `ask` publishes an
  ephemeral request event, suspends the caller, and resolves through a reply that may save a per-project allow
  [6][21]. MCP and Code Mode reuse these mechanisms rather than adding privileged paths [28][27].

## How it works

OpenCode is an open-source AI coding agent under the MIT licence [1][2]. Scope: read at commit `ee368d2`
(2026-11-05) on `dev`; links are pinned there except 43–46, which were read on `dev` on 2026-12-01. On 2026-12-01 the
`/api/event` route, its "Volatile by contract" description and the 4,096-frame capacity were still unchanged on `dev`
[43][44], as were the `durable`/`ephemeral` constructors [45] and `allow`/`ask`/`deny` literals [46]. The SSE union did
change: it now includes `Space.Event.Definitions`, and `server.connected` carries an optional `stream` field for the
stream's random ID [43].

### One server, many clients

The CLI starts the server as a process. `opencode serve` has three modes (foreground, service and stdio), binds to
`127.0.0.1` unless configured otherwise, and generates a random 32-byte password when it is not given one [39].
Requests authenticate with the username `opencode` plus that password, or with a signed session token; the signing key
is derived from the password, so rotating it revokes every session, and tokens last 30 days [18].

The server is scoped by directory rather than by process. A request names its location with a `location[directory]`
query parameter or an `x-opencode-directory` header and falls back to the working directory; middleware then provides
the services for that location [19]. A location is a directory reference, and events carry one
unless the publisher marks them global [20].

Clients sit outside that boundary. The TUI builds an SDK client and reconnects when the connection drops [40]; the
CLI's `api` command resolves an operation id against `/openapi.json` and sends it [38]; and networked and embedded
OpenCode use the same generated Effect client over different transports [15].

### Schema-first protocol and generated clients

`packages/protocol` composes the API from named groups: session, message, permission, mcp, plugin, config, event,
rpc, pty, file, model, provider, worktree and others [8]. Each group declares endpoints with Effect Schema for path,
query, payload and success values. The event group declares an SSE endpoint whose data is a union built from the event
manifest [9].

Two artefacts follow. `generate-openapi.ts` writes `packages/protocol/openapi.json` and exits non-zero when the
committed document differs from the source [14]. `@opencode/httpapi-codegen` reflects the same `HttpApi` into a
contract and emits a rich Effect client and a zero-Effect Promise client [15]. Its rules commit generated source,
regenerate in CI, expose streams as `Stream` or `AsyncIterable`, and never reconnect automatically [15].

The schema package is the only home for shared contracts. Its contributor guide fixes the dependency direction
(schema, then protocol, then server), requires one canonical definition per contract with no duplicates "for
generation convenience", and separates current contracts from retained V1 ones [3]. The OpenAPI document and both
clients are therefore projections of one source, not parallel hand-written surfaces.

### The event bus and the stream clients subscribe to

An event definition is a schema, a type and a durability class. A durable one names its aggregate field and version and
carries `{aggregateID, seq, version}`; an ephemeral one has no envelope. Both carry an id, creation time, type,
optional metadata, optional location and data [4].

The bus has two sides. All published events go to an in-memory PubSub for live subscribers. Durable events commit
inside an immediate SQLite transaction: reserve the next per-aggregate sequence, run projectors in the same
transaction, record the sequence, then notify live subscribers [20]. Payload retention is separate: rows are written
only with `persist`, which defaults to off, so sequences and projections advance without a replayable log [20]. A
durable read is `log({aggregateID, after, follow})`, which replays existing rows and then transitions to live,
emitting one `log.synced` marker at the replay watermark [20].

The public feed is a deliberately weaker contract. `GET /api/event` takes an optional list of event types and returns
server-sent events; its OpenAPI description says: "Volatile by contract: a slow consumer overflows and fails the
stream, and events during disconnection are missed" [9]. The handler sends a `server.connected` event first and a
comment heartbeat every 15 seconds [17].

Delivery is encoded once and queued per connection: one listener filters public events, encodes one SSE frame and
offers it to each subscriber's dropping queue of 4,096 frames. On overflow that queue is failed while every other
subscriber keeps receiving the same frames in order [16]. The design note calls it "an independent finite lag budget"
per connection and the capacity a compatibility value, not a measured optimum [41]. If encoding fails, every
connection is failed, because staying connected would hide a silent gap [41].

Clients rebuild reliability above that. One process shares one SSE connection among all its subscribers, filters
events by type client-side, and always passes `server.connected` through so a filtered subscriber can resync after a
reconnect [37]. For one aggregate's history, the session log endpoint accepts an exclusive `after` sequence and
`follow`, and streams durable events followed by live ones [13].

### Plugins and hooks

A plugin is a module exporting an id and an Effect that receives a context of domains: agent, command, mcp, model,
provider, tool, event, permission, rpc, session, shell, skill, storage, vcs, websearch and worktree [35]. Four sources
exist — built in, package, local path, SDK module — and a plugin may declare server, TUI, RPC or GUI features [5].

There are two kinds of extension point, and the distinction is the interesting part.

| Kind | What it does | Ordering and lifetime |
| --- | --- | --- |
| Transform | A synchronous editor over one registry (agents, commands, tools, providers, models, MCP servers, skills…) [35] | Replayed in order onto a fresh value; readers see immutable snapshots [35] |
| Runtime hook | A mutable event before or after an operation (model dispatch, session context, permission, shell, tool) [35] | Runs sequentially; later hooks observe earlier mutations [35] |

Only `tool.execute.before` may fail, rejecting the call before the tool runs; registrations live in the caller's
scope and dispose with it, and a callback can be limited to one provider [22][35].

Because transforms rebuild from a fresh value, a plugin can be added, updated or removed while running, and state is
recomputed rather than patched. The supervisor keeps one active generation per plugin; a failed update leaves the
running generation in place and records a failure state with an error and reference [26]. Plugin state is exposed,
and `plugin.updated` is a public event [5].

Plugins can register schema-typed RPC methods through one route, `POST /api/rpc/:rpcID/:method` [12], and their
declared events travel on the public stream as `rpc.*` [9].

### Built-ins are plugins too, but not equally powerful

OpenCode's configuration wiring is built from plugins using the same `define` entry point: built-ins apply config for
agents, commands, compaction, MCP, providers, policy, shell, skills, tool output, web search, worktrees and snapshots
[24]. The MCP one merges server definitions and timeouts across config documents on `config.updated` and writes them
through the same transform API third parties use [33][31]. A second adjusts Code Mode defaults for known third-party
MCP servers so their own Code Mode does not nest inside OpenCode's [25].

Two built-ins are guarded from removal, the OpenCode provider and config policy plugins; the rest can be removed [24].
That is close to Totem's "removable, but never locked out", except that removing the policy plugin is a configuration
decision, not a fail-closed core behaviour.

Authority is not equal: built-ins are constructed with internal services, while an external plugin receives curated
domains — sessions, shell, tools, MCP, credential activation, events, storage [24][23][35]. A plugin declares features,
not permissions [5]. The design record says it directly: "Sharing a tool type does not imply equal authority" [42].
One extension *contract*, two trust tiers.

### Config layering

Config is discovered from a platform system directory, a macOS MDM preferences plist, the global directory, an explicit
file, host-passed files, a walk up project directories, and Claude/agents compatibility roots [32]. Files are JSON or
JSONC, support variable substitution, and are normalised and validated [31].

Load order, lowest to highest: managed policies, integration documents, well-known documents, global, explicit, direct,
project directories, inline environment content, managed settings [31]. Settings are read per key: the last document
defining a key wins, with no deep merge [31]. Collections are the exception: MCP servers merge per name across
documents in load order, and timeouts merge field by field [31][33].

Managed settings load last so they override everything, and the MDM plist outranks the system directory [31]. Policies
split out of them and evaluate first, so an organisation's policy outranks user and project policy while those
documents' settings keep top priority [31]. Policy evaluation reverses entry order, takes the last match, and defaults
to `allow` [34]. Actions are a closed set — provider use, tool use, integration connect and use, MCP use, skill use,
plugin use, web-search use — each `allow` or `deny` [7].

Config is watched: filesystem updates debounce for 100 ms, documents are recomputed, and `config.updated` fires only
when the result changed [31]. Domains rebuild from a synchronous snapshot, so a reload right after a write sees it
before the event arrives [31].

### Permissions

A rule is an action, a resource and an effect of `allow`, `ask` or `deny` [6]. Evaluation takes the last matching rule
across the merged rulesets, else `ask` [21]. A request carries a session, an action, one or more resources, optional
save patterns, metadata and source [6].

A request is denied if any resource is denied, else `ask` if any resource asks, else `allow`; a plugin hook
`permission.evaluate` may change the effect before use [21]. A configured `deny` always wins over an `ask`.

`ask` is an event, not a callback into a UI: the service records a pending request, publishes ephemeral
`permission.asked`, and the caller waits on a deferred [6][21]. Replies are `once`, `always` or `reject` [6].
`always` saves one permission per save pattern for the project in SQLite, then re-evaluates other pending requests so
a parallel batch settles at once [21]. The protocol exposes pending requests, saved permissions and reply routes [11].
A rejection with feedback becomes an error carrying that feedback; a plain rejection ends the step [21].

Two details matter. An "unattended" ruleset covers work nobody can approve, such as a scheduled check: an `ask` becomes
`allow` only if every resource is explicitly allowed there, and is otherwise denied with a message saying nobody is
present [21]. The default is denial, not a pending request that never resolves. And because the permission events are
ephemeral, the approval conversation is not retained even though the saved allow is [6].

### MCP

MCP is configured as named local or remote servers, with routes to list, connect, disconnect, remove, and read the
resource catalogue [10]. Plugins can add or edit server definitions through an MCP transform before they start
[35][33].

MCP tools become ordinary tools: each is registered under a namespace derived from its server with a per-tool
`codemode` flag [28]. Every call passes the normal permission check with the namespaced tool name as action and `*`
as resource, then dispatches and translates content and structured output [28]. Tool-list changes drive a registry
reload [28], and the adapter publishes status, tool-list and resource-list changes on the bus [29].

The direction is not only inbound: an experimental route lets a *client* attach over a WebSocket and host an MCP
server, its tools available while the socket is open, one JSON-RPC message per frame [10]. Capability arrives through
the same vocabulary, not a special integration.

### CLI and Code Mode

The CLI is a generic API client: `opencode api <operationId>` fetches the OpenAPI document, resolves the operation to
a method and path, interpolates parameters and sends it [38]. No per-endpoint CLI code can drift.

Inside the agent, Code Mode is a purpose-built interpreter, not a sandbox around Node: programs cannot directly
access the network, filesystem, processes or application APIs; access goes through host tools and extensions (the
agent exposes `fetch` [30]), under limits on time, tool calls, output and data [36]. Tools are nested namespaces
addressed as `tools.<namespace>.<tool>`, and every value crossing the boundary is copied [36].

The registry decides what the model sees: Code Mode eligible tools are reachable only through one `execute`;
`codemode: false` tools are direct; if `execute` is disabled by permission, all tools become direct [27]. The
`execute` description is fixed guidance while the catalog arrives as instructions [30]. Its hooks can deny a call
before the host, and a denied call fails the way that call would [36].

## What it means for Totem

OpenCode does not have Totem's domain model. It has no things, no flows and no path tree; its nearest equivalent to a
path is a location, which is a directory key for a service graph [19]. What transfers is the machinery around the
domain: how one contract becomes many clients, how an event stream is split into live and replayable halves, how an
extension point is registered and torn down, and how an approval becomes an event.

| Totem primitive | Closest OpenCode mechanism | What Totem still has to supply |
| --- | --- | --- |
| Event | `durable`/`ephemeral` definitions, per-aggregate sequence and version, transactional projectors [4][20] | Causality envelope, provenance, delivery class, retained and ephemeral schema annotations |
| Path | `Location.Ref` plus path-shaped permission resources [19][6] | A real tree with stable ids; a location is a cache key, not an identity |
| Schema | Canonical contracts in one schema package, generated OpenAPI and clients [3][8][15] | Versioned majors, capability annotations, retained values |
| Adapter | Plugin with transform and runtime hooks, scoped registration, typed RPC [35][12] | Grants over network, USB, radios and filesystem; adapters on adapters |
| Route | Typed event subscription and per-type SSE filtering [35][9] | Path and schema patterns, delivery class, per-route backpressure |
| Grant | `{action, resource, effect}` rules plus managed policy [6][21][34] | Thing-scoped grants, monotonic delegation, rate limits, approval provenance |

Three lessons are sharper than the table.

**The event contract is the product.** OpenCode's event union is generated from the same definitions the bus
publishes, so client types, server encoding and persisted rows cannot disagree [4][9]. Totem's "everything emits
events" only becomes usable by clients if the event catalog is generated and versioned the same way.

**Volatility is a documented feature, not an accident.** The feed says what it does not promise, and clients share one
connection, filter locally and resync on `server.connected` [9][37]. Totem's `latest` and `reliable` classes need
this split: a surface that may drop and one that does not.

**Approval is a request event with a deadline, not a modal.** `ask` suspends the caller, publishes an ephemeral
request, and resolves on a reply; saved approvals are data, and the unattended case denies by default [21]. That is
Totem's grant invariant 8 almost line for line, including the failure it avoids: an agent waiting forever on someone
asleep.

The gaps matter too. OpenCode plugins are in-process modules; an external plugin gets shell, session and tool domains,
and a plugin declares features rather than permissions, so I found no capability manifest or sandbox in the plugin
load path [35][5][26]. Totem's invariant 7 says grants also cover egress, radios and the filesystem, so this trust
model cannot be copied wholesale. Similarly, built-in tools such as `read`, `shell` and `webfetch` pass a specific
resource — a file path, a shell command, a fetched URL — while other calls, such as MCP tool calls, pass the literal
`*` [47][48][49][28]; Totem needs the resource to be a thing or a subtree, or a grant cannot express "this adapter may
read any sensor under `/house/upstairs`".

## Design implications

1. **Generate the contract and both clients from one definition, and fail CI when they are stale.** Follow the
   schema → protocol → server direction and the `--check` pattern [3][14][15]. In Rust that means one crate of
   schema definitions, one generated OpenAPI document, and generated clients committed with a regeneration test.

2. **Serve two event surfaces with different promises.** A live stream that sends a `totem.connected` frame, a
   heartbeat, filters by schema, and documents that disconnects lose events; and a replay read that takes a cursor and
   a follow flag, with one marker where replay becomes live [9][13][17][20]. Put the difference in the contract, not
   in client folklore.

3. **Bound each subscriber, not the bus.** Encode once, offer to a per-connection dropping queue, and on overflow fail
   only that subscriber [16][41]. A consumer that cannot keep up must not slow a light turning on.

4. **Adopt the permission algebra, then strengthen its subject.** Rules of action, resource and `allow`/`ask`/`deny`
   with last-match-wins and a default of `ask` are small enough for the core and expressive enough for adapters
   [6][21]. Replace the flat string resource with a path pattern plus schema, keep `action` as an audit label, and
   make `always` pin to the thing id rather than the path, as invariant 1 requires.

5. **Make `ask` an event pair with a deadline.** Publish a request event, suspend the request by its correlation id,
   and resolve on a reply event; add the unattended rule that denies when no principal can answer [21]. That is the
   same shape as the request lifecycle Totem already needs, so it should not become a second mechanism.

6. **Give adapters two registration modes and one lifetime.** A transform that contributes to a registry by replay, and
   a hook that intercepts an operation in order, both owned by the adapter's scope [22][35]. Replayable transforms are
   what make a hot-swapped adapter's contributions disappear cleanly; ad-hoc mutation of shared state is what makes
   them linger.

7. **Ship built-ins through the public adapter API, and keep the core to the bus, grants, schemas and the supervisor.**
   OpenCode applies config, policy and MCP defaults as built-in plugins [24][33][25]. Totem's RULES.md asks for the
   same; the example shows it is practical, and also shows the trap: built-ins with private service handles are a
   second, undocumented API [24][42]. If a built-in needs something, it belongs in the public adapter contract.

8. **Make Code Mode the agent's single tool surface.** One `execute` call per turn with a catalog generated from
   schemas, per-call grant checks inside it, and an explicit opt-out to direct tools [27][30][36]. This is how
   "anything can drive anything" stays one permission-checked path instead of one tool per integration.

9. **Let the CLI be a client, not a second API.** A generic operation command that resolves against the OpenAPI
   document removes a whole class of drift [38], and it satisfies the rule that no endpoint may exist for one client
   only.

## Open questions

1. **What is an adapter allowed to be?** OpenCode's plugins are in-process modules without a capability manifest
   [35][5][26]; Totem's invariant 7 promises grants over egress, radios and filesystem. Options: (a) in-process
   trusted adapters for the first milestone, with a reviewed manifest and the capability-diff gate; (b) wasm or
   process isolation from day one for everything, built-ins included; (c) in-process for built-ins and first-party
   adapters, isolated for third-party ones. I recommend (c): it keeps the first milestone shippable, keeps "no
   privileged code path" true at the API level, and puts isolation where untrusted code enters. It costs two runtimes,
   so (a) is cheaper if no third-party adapters ship first.

2. **One stream or two?** OpenCode keeps a volatile SSE feed and a separate durable log read [9][20]. Totem could put
   a cursor and a delivery class on one subscription instead. Two surfaces match the `latest`/`reliable` split and are
   easier to reason about; one is easier for clients. I recommend two with one event schema, because a single endpoint
   that is sometimes replayable makes the guarantee a request parameter.

3. **Does a grant follow the thing or the name?** OpenCode saves an `always` approval per project, action and resource
   string [21]. Totem's invariant 1 says grants pin to ids, so replacing a bulb must not inherit the old bulb's
   grants. I recommend pinning to the id, plus an explicit "move grants to the new device" action that emits an event
   rather than a silent migration. The UI cost is real: users expect "always" to keep working after they swap
   hardware.

4. **How much of the location model does Totem need?** OpenCode builds a service graph per directory and scopes config,
   plugins and permissions to it [19][31]. Totem's equivalent scope might be a home, a site or a federation peer. I
   recommend one bus and one grant table, with a site as a path prefix plus a federation adapter, because per-scope
   graphs make cross-scope flows expensive. That needs a decision record.

5. **Should managed policy and runtime grants be one mechanism?** OpenCode has two: config policies with
   `allow`/`deny` over a closed action set [7][34], and runtime permissions with `allow`/`ask`/`deny` [6][21].
   The subjects and precedence differ, and the split is defensible. Totem could unify them into one statement type
   with a source field and explicit precedence. I recommend one evaluator and one shape, managed ahead of user,
   because two engines is two places to get a fail-open bug.

6. **Should MCP be bidirectional from the start?** OpenCode both consumes MCP servers and lets a client host one over
   a WebSocket [10]. Totem's topic 21 treats MCP as a projection of the bus. I recommend inbound MCP servers first
   (tools and resources mirrored as things), then client-hosted MCP as an ingress adapter, and neither path bypassing
   grants.

## Sources

Read at commit `ee368d2ab04b89f0eeb691a0e69c9a195893aa19` (2026-11-05), `dev` branch. Each entry links to that
commit except entries 43–46, which were read on `dev` on 2026-12-01.

1. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/README.md — project description.
2. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/LICENSE — MIT licence.
3. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/schema/AGENTS.md — schema package rules.
4. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/schema/src/event.ts — event definitions.
5. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/schema/src/plugin.ts — plugin sources and features.
6. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/schema/src/permission.ts — permission rules and events.
7. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/schema/src/config/policy.ts — managed policy statements.
8. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/protocol/src/api.ts — API group composition.
9. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/protocol/src/groups/event.ts — SSE event contract.
10. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/protocol/src/groups/mcp.ts — MCP routes.
11. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/protocol/src/groups/permission.ts — permission routes.
12. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/protocol/src/groups/rpc.ts — plugin RPC route.
13. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/protocol/src/groups/session.ts — session log route.
14. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/protocol/script/generate-openapi.ts — OpenAPI generation and check.
15. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/httpapi-codegen/README.md — client generation rules.
16. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/server/src/event-feed.ts — encoded feed and per-subscriber queues.
17. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/server/src/handlers/event.ts — SSE handler.
18. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/server/src/auth.ts — password and session tokens.
19. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/server/src/location.ts — location middleware.
20. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/bus.ts — bus, durable log, projectors.
21. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/permission.ts — permission evaluation and approval.
22. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/plugin/hooks.ts — hook registry and ordering.
23. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/plugin/host.ts — plugin host services.
24. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/plugin/internal.ts — built-in plugin set and guarded ids.
25. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/plugin/mcp-codemode-defaults.ts — built-in MCP defaults plugin.
26. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/plugin/supervisor.ts — plugin supervision and failed updates.
27. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/tool.ts — tool registry and Code Mode gate.
28. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/tool/mcp.ts — MCP tools as ordinary tools.
29. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/mcp/index.ts — MCP lifecycle and events.
30. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/codemode/tool.ts — the execute tool.
31. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/config.ts — config load order and watching.
32. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/config/discovery.ts — config sources.
33. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/config/plugin/mcp.ts — MCP config merge.
34. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/managed-policy.ts — policy precedence.
35. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/plugin/src/effect/README.md — plugin API and hook domains.
36. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/codemode/README.md — interpreter and tool contract.
37. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/client/src/shared-events.ts — shared client subscription.
38. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/cli/src/commands/handlers/api.ts — generic API command.
39. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/cli/src/server-process.ts — server startup and defaults.
40. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/tui/src/app.tsx — TUI as API client.
41. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/specs/v2/event-stream-architecture.md — event feed decision record.
42. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/specs/v2/tools.md — tool contract and authority note.
43. https://github.com/anomalyco/opencode/blob/dev/packages/protocol/src/groups/event.ts — SSE event contract on `dev`.
44. https://github.com/anomalyco/opencode/blob/dev/packages/server/src/event-feed.ts — encoded feed and per-subscriber queues on `dev`.
45. https://github.com/anomalyco/opencode/blob/dev/packages/schema/src/event.ts — event definitions on `dev`.
46. https://github.com/anomalyco/opencode/blob/dev/packages/schema/src/permission.ts — permission rules and events on `dev`.
47. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/file-access.ts — file read permission resources.
48. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/tool/plugin/shell.ts — shell permission resources.
49. https://github.com/anomalyco/opencode/blob/ee368d2ab04b89f0eeb691a0e69c9a195893aa19/packages/core/src/tool/plugin/webfetch.ts — webfetch permission resource.
