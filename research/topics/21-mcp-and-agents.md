# Agent surfaces: MCP, Home Assistant and Code Mode

## Summary

- MCP's 2026-07-28 revision is stateless and request-driven: no sessions or
  handshake, per-request capabilities, a mandatory `server/discover`, and
  `subscriptions/listen` for change notifications [1][2][4][10].
- Its surfaces are tools, resources, prompts, elicitation through
  multi-round-trip requests, and optional Tasks and Events extensions; sampling,
  roots and logging are deprecated [1][3][5][15][16].
- Home Assistant projects one internal LLM API — tools plus a prompt, with
  MCP-compatible annotations — over MCP: Device control for exposed entities and
  an admin-only Home Assistant set; its server supports tools, prompts and one
  resource, but not sampling or notifications [19][21][22].
- openHAB, Homey and ha-mcp converge on an MCP server with account sign-in or
  a user token, but differ in power: openHAB gates dangerous features, ha-mcp
  advertises 87 tools behind an administrator token [26][27][28].
- Code Mode replaces tool-per-capability with a confined script over a generated
  API; Cloudflare and Anthropic describe it as scaling better and keeping
  intermediate data out of context, and OpenCode ships a confined implementation
  [29][30][32].

## How it works

### The protocol in brief

MCP uses JSON-RPC 2.0 between hosts, clients and servers [1]. The 2026-07-28
revision, current at the time of writing, removed the `initialize` handshake and
protocol-level sessions: each request carries its version and capabilities in
`_meta`, clients should identify themselves, and servers must implement
`server/discover` [2][10]. Discovery may return free-form `instructions` for the
model [10]. The transports are stdio and Streamable HTTP; HTTP+SSE is deprecated
[2][3]. This is a breaking revision: SSE resumability, the HTTP GET endpoint,
`ping` and `logging/setLevel` are gone [2]. Code written for 2025-11-25 assumes
a handshake and, on HTTP, a session, both of which are gone [2].

| Surface | Driven by | What it carries | Status |
| --- | --- | --- | --- |
| Tools | model | schema-described calls with input/output schemas and annotations | core [7] |
| Resources | application | URI-addressed context, templates and annotations | core [8] |
| Prompts | user | parameterised message templates | core [9] |
| Subscriptions | client | list-changed and resource-updated notifications on one stream | core [4] |
| Elicitation | server, answered by a user | form or URL questions inside a request | core [6] |
| Sampling | server | a server-requested LLM completion | deprecated [3] |
| Tasks | server | a durable handle for a long-running request | extension, Beta to Core [15][17] |
| Events | server | filtered upstream occurrences with cursors | extension, Beta [16] |
| Authorization | client and server | OAuth 2.1 access to a resource server | core, optional [11] |

### Tools

A tool has a name, optional title and description, `inputSchema`, optional
`outputSchema`, annotations and icons [7]. Tools are model-controlled; the
specification says a human should always be able to deny an invocation [7].
JSON Schema defaults to 2020-12 [7]. Annotations (`readOnlyHint`,
`destructiveHint`, `idempotentHint`, `openWorldHint`) are hints; the defaults
assume the worst, and clients must not trust them on an untrusted server [14].
Names should be 1 to 128 characters from a restricted set and unique per server;
aggregators disambiguate collisions [7]. Servers should order tools
deterministically and include `ttlMs` and `cacheScope` for caching [2][7].

`tools/list` must not vary per connection, but may vary by the authorization
presented on the request — presentation, not enforcement [7]. `tools/call`
returns content or `structuredContent`, with `isError` for execution failures
[7]. Stateful tools use explicit handles as ordinary arguments, because there is
no session to hang state on; a handle is a name, not a capability [7].

### Resources and prompts

Resources are URI-addressed context, application-driven, with RFC 6570
templates and annotations for audience, priority and last-modified time [8].
`resources/read` may return several contents for one URI and may itself return
an `InputRequiredResult` [8]. Resource updates go through
`subscriptions/listen` [4][8]. Prompts are user-controlled templates with
arguments, listed with `prompts/list` and rendered with `prompts/get`; the
usual use is a slash command or an explicit picker [9]. Prompts may also return
an `InputRequiredResult` [9].

### Subscriptions

`subscriptions/listen` opens one long-lived request whose response stream
carries notifications [4]. It replaces the old `resources/subscribe` method and
HTTP GET endpoint [2][4]. The client opts into `toolsListChanged`,
`promptsListChanged`, `resourcesListChanged` and a list of
`resourceSubscriptions` URIs [4]. The server acknowledges first, must not send
unrequested types, and tags every notification with the request's JSON-RPC id
as `subscriptionId` [4]. On stdio, subscriptions do not survive a reconnect [4].
This is not an event bus: core MCP carries list and resource changes, not
arbitrary occurrences [4][16].

### Elicitation and multi-round-trip requests

The 2026-07-28 revision replaced server-initiated requests with Multi
Round-Trip Requests (MRTR) [2][5]. A server returns `InputRequiredResult`
(`resultType: "input_required"`) with an `inputRequests` map and an optional
opaque `requestState`; the client retries the original request with
`inputResponses` and the same `requestState`, under a new id [5]. MRTR is
allowed only on `tools/call`, `resources/read` and `prompts/get` [5].
`requestState` is attacker-controlled: if it affects authorization it must be
integrity-protected, bound to the principal, short-lived and checked against the
originating request [5].

Elicitation is the user-facing form. Form mode uses a flat JSON Schema (strings,
numbers, booleans, enums and multi-select enums); URL mode sends the user to an
external page that the client must not pre-fetch [6]. Form mode must not ask for
passwords, keys, tokens or payment credentials; those must use URL mode [6].
Responses are accept, decline or cancel, and the client must show which server
is asking [6]. Servers must bind elicitation to the user identity, and URL mode
has a documented phishing risk when the user who starts the flow is not the one
who finishes it [6].

### Sampling, tasks and events

Sampling is deprecated with roots and logging; new code should not adopt it, and
the earliest removal is the first revision on or after 2027-07-28 [3]. The
migration is to call the model provider directly [3]. Tasks moved to the
`io.modelcontextprotocol/tasks` extension, currently Beta to Core [2][17]. A
long call returns `CreateTaskResult` with a `taskId`, status, TTL and poll
interval, durably created before the response [15]. Clients poll `tasks/get`,
supply input with `tasks/update`, and cancel cooperatively with `tasks/cancel`;
statuses are working, input_required, completed, failed and cancelled [15].

The Events extension (`io.modelcontextprotocol/events`, Beta, requires
2026-07-28 or later) adds occurrences with argument and payload schemas and
three delivery modes: poll, push and signed webhook [16]. Cursors give
at-least-once when the upstream is durable, `truncated` signals gaps and
`eventId` deduplicates [16]. Payloads are untrusted and can carry prompt
injection; servers should send minimal payloads, and authorization is checked at
subscribe time and again at delivery [16].

### Authorization

Authorization is optional; HTTP should follow it, and stdio should take
credentials from the environment [11]. The MCP server is an OAuth 2.1 resource
server, the client an OAuth client, and the authorization server separate [11].
Servers must implement Protected Resource Metadata (RFC 9728); clients must use
it and send the RFC 8707 `resource` parameter on both requests [11]. Client ID
Metadata Documents are preferred; Dynamic Client Registration is deprecated but
still allowed [2][3][11]. Scopes belong to the authorization server: servers
should put the needed scope in `WWW-Authenticate` and clients should ask for the
minimum [11][12]. Token passthrough is forbidden, and a state handle is not
authentication [11][12].

### What goes wrong

Confused deputy: a proxy with a static third-party client ID lets a malicious
client ride an existing consent cookie; per-client consent fixes it [12]. SSRF:
a malicious server puts internal URLs in OAuth metadata; require HTTPS, block
private and link-local ranges, validate redirects and consider an egress proxy
[12]. A local stdio server is ordinary code with the user's environment, files
and network [13]. Tool names and descriptions are instructions the model reads,
so a catalogue can be poisoned or changed after approval — a rug pull — even if
the tool is never called [13]. Any external content can carry indirect prompt
injection; OWASP's answer is least privilege, human approval for high-risk
actions, output validation and segregating untrusted content, not a better
prompt [33].

### Home Assistant

Home Assistant added an MCP server and client in 2025.2 on 2025-02-05 [24]. The
design is clean because HA already had an internal LLM API: an API is a set of
tools plus a prompt that explains them [21]. Assist ("Device control") reads and
controls entities exposed to Assist and cannot administer. Home Assistant
manages registries, logs, history, automations and config entries, reaches all
entities, and is admin-only [21][22]. Integrations contribute tools per request
from an `llm.py` platform; names must start with the domain and two underscores
(enforced from 2027.3); annotations mirror MCP's four hints and are passed on
[21].

Every API is served at `/api/mcp/<API ID>` — Assist at `/api/mcp/assist` — plus
a main `/api/mcp` [19][21]. The main URL's options choose tool sets, whether an
administrator is required, and whether it is read-only. Per-set URLs ignore
those options, are never read-only, and all except Device control require an
administrator [19]. Authentication is OAuth 2.0 with PKCE and Client ID Metadata
Documents; HA's server does not use a client secret and does not implement RFC
7591 registration [19]. HA's 2026.11.3 documentation lists tools, prompts and one
resource (`homeassistant://assist/context-snapshot`); sampling and notifications
are explicitly unsupported [19]. The client is thinner: tools only, a 30-minute
refresh, Streamable HTTP then SSE, and no prompts, resources, sampling or
notifications [20]. HA's other agent surface is the conversation API:
`POST /api/conversation/process` takes text, language and optional agent,
conversation, device and satellite ids, and returns a structured response [25].

Exposure is a separate policy from tool selection: Assist sees only exposed
entities, with the documented exception that the admin-only Home Assistant set
reaches everything [22][23]. That set's `call_action` tool can act on any entity
and does not ask before acting, which HA's docs warn can change things the user
did not intend [22]. HA also notes that a voice satellite is not signed in, so
an admin-only set makes every request from that satellite fail, including Device
control [22]. Identity is the permission model.

### Other smart-home agent surfaces

The community `ha-mcp` server advertises 87 tools, is built on FastMCP and can
run in-process as an integration; setup asks for an administrator's long-lived
token or a dedicated admin account, and the connection URL is itself a secret
[26]. It shows demand for a richer tool surface and the blast radius of an admin
token [19][26]. openHAB's add-on listens on `/mcp` with a bearer token tied to
the user; full REST access, scripting, logs, UI design and static-file writes
are separate default-off settings [27]. It resolves items through the semantic
model and fuzzy matching rather than exact item names [27]. Homey runs one
hosted server at `mcp.athom.com`, signed in with a Homey account, exposing
devices, Flows, Advanced Flows and Moods [28]. Transport is converging; permissions are the
difference.

### Code Mode

Cloudflare (2025-09-26) exposes a single `execute` tool; the model's TypeScript
runs in a V8 isolate with no internet, and its only route out is RPC back to the
agent loop, which dispatches to the connected MCP servers [29]. The claims are
that models write code better than they emit tool calls, that intermediate
results need not pass through the model, and that agents therefore handle many
more tools [29]. Anthropic (2025-11-04) presents MCP servers as a file tree or
searchable index, loads definitions on demand, filters results in the execution
environment, and reports a reduction from about 150,000 to 2,000 tokens (98.7%)
in its example [30]. Anthropic's later tool-search work (2025-11-24) cites 58
tools consuming about 55,000 tokens and argues for loading definitions on
demand [31]. OpenCode's `@opencode/codemode` package is explicit about safety: a
confined interpreter, no network, filesystem or process APIs, host tools only,
limits on time, calls and output, hooks that can deny a call, and idempotent or
durable tools for suspend and resume [32]. Authorization belongs in each tool's execute function
[32].

## What it means for Totem

MCP is a client protocol, not an event bus: core MCP is request-driven, and only
the Events extension carries occurrences [4][16]. Totem is a stream of events
that exists whether or not anyone listens, so MCP must be a projection of the
bus, not a second core.

**Adapters.** An `mcp-server` adapter projects the bus: it authenticates a
principal, lists the tools and resources that principal may see, translates
calls into request events, and streams subscriptions. An `mcp-client` adapter
mounts a remote server as a subtree of things: tools become request routes,
resources read routes, events inputs. Both are removable, use the public adapter
API, and get no private path to core state (principle 1). A `codemode` adapter
is a third.

**Flows.** A client adapter is an input or output like any other (principle 4).
Whether it polls, streams or registers a webhook is invisible to the flow
(principle 5); the Events extension makes that choice at the MCP edge [16]. A
flow that turns on a porch light when a remote MCP event arrives is a route from
the `mcp-client` adapter's event output to the light adapter's request input;
whether the remote side pushed or the adapter polled is not part of the flow.

**Events.** `tools/call` becomes a request event with correlation id, deadline
and provenance; the confirmation is the result and `request.rejected` is the
error. `resources/read` queries retained values or the storage adapter.
`subscriptions/listen` is a route; `resourceSubscriptions` are per-path routes;
`events/*` is a cursor over storage. Principle 8 holds: no storage, no replay.

**Things.** A remote MCP server is a thing with child things; a tool is a
capability, not a thing. A car, a bank feed and an LLM all expose schemas and
requests, so MCP is one binding among several (principle 6).

| Need | MCP surface | Totem primitive |
| --- | --- | --- |
| Discover | `server/discover`, `tools/list`, `resources/list` | path tree and schema registry |
| Read | `resources/read` | retained schema or storage query |
| Act | `tools/call` | request event and confirmation event |
| Watch | `subscriptions/listen`, `events/*` | route with a cursor |
| Ask | elicitation through MRTR | `ask` grant and correlation id |
| Run long | Tasks extension | request lifecycle and durable handle |
| Authenticate | OAuth 2.1 | principal and grants |
| Compose | Code Mode or generated SDK | typed client over the core API |
| Audit | an admin-only view | event log and audit adapter |

The safety boundary is the grant check on the bus, not MCP. A token
authenticates a client; it does not authorize a tool. Check principal, path,
schema and provenance where the event is emitted (principle 1). Annotations are
hints, never authorization [14]; descriptions are untrusted and should be
pinned and diffed by the capability gate.

Prompt injection is the same problem from the other side: any payload, resource,
result or remote description can carry it [16][33]. Containment, not a better
prompt: least privilege, `ask` on physical actions, rate-limited grants,
ephemeral schemas excluded from storage and LLM adapters, and provenance through
`caused_by`. An LLM-derived request caused by `external_untrusted` content must
not unlock a door.

HA is the best surface precedent and the best permission cautionary tale: one
API for Assist and MCP, shared annotations, separate exposure, read-only and
admin modes [19][21][22][23]. But `call_action` is an all-or-nothing escape
hatch [22]; Totem can replace it with per-path grants and `ask`.

The other projects agree: ha-mcp shows demand and blast radius [26]; openHAB
shows default-off dangerous capabilities [27]; Homey shows a hosted relay with
sign-in [28]. None makes the transport the security model.

Code Mode is the scaling answer: one tool per light does not survive hundreds of
things. A generated API plus a confined interpreter keeps context small and puts
authorization in each host call [29][30][32].

## Design implications

1. **Ship MCP as two ordinary adapters, plus Code Mode as a third.** Build
   `mcp-server` and `mcp-client` against the public adapter API, with manifests,
   grants and sandbox capabilities like any other adapter. No private path to
   core state (principle 1).

2. **Expose verbs, not devices.** A small, stable surface — discover, describe,
   read, request, watch — generated from the path tree and schema registry beats
   one tool per bulb. It keeps the tool count bounded, keeps device words out of
   the core (principle 6), and lets `tools/list` vary by grant [7]. Offer
   per-thing tools only as generated views if clients select them better.

3. **Make every tool call a request event.** Map `tools/call` to a request with
   `correlation_id`, `deadline_ms`, `traceparent` and provenance; answer with the
   confirmation, and let `request.rejected` (`no_route`, `denied`, `timeout`)
   become the error. This is how the MCP surface and the flow engine share
   one audit trail.

4. **Make resources read-only views, and never leak ephemeral schemas.** Map
   `resources/read` to retained values or the storage adapter; return an error,
   not an empty list, when a resource is missing [8]. Exclude ephemeral schemas
   from resources and from every LLM adapter, even one subscribed to `/**`.

5. **Implement subscriptions as routes with cursors, and say when history is
   missing.** Map `subscriptions/listen` to a route and `resourceSubscriptions`
   to per-path routes; tag notifications with the subscription id [4]. Without
   storage, start from now and report `truncated: true`; with it, resume from
   the cursor. Use Events for poll, push or webhook rather than inventing a
   fourth mode [16].

6. **Implement elicitation as the wire form of `ask`.** Return an
   `InputRequiredResult` with an integrity-protected `requestState` binding the
   principal, request digest and a short expiry; make approvals single-use where
   they redeem something [5]. Form mode for non-secret parameters, URL mode to
   the vault for credentials; never let a model answer its own elicitation [6].

7. **Do not depend on sampling.** Treat it as a deprecated compatibility path
   [3]. Model calls belong to an LLM adapter with its own grants, cost and
   audit. If an older client only speaks sampling, put the bridge in a labelled
   adapter, not the core.

8. **Implement tasks as long-running request events, then adapt to the
   extension.** Create the durable handle before acknowledging, expose
   `tasks/get`, `tasks/update` and cooperative `tasks/cancel`, and map the five
   statuses onto the request lifecycle [15]. A task is a longer deadline, not a
   second scheduler.

9. **Project grants into OAuth scopes, but enforce grants.** Make `mcp-server`
   an OAuth 2.1 resource server with Protected Resource Metadata and RFC 8707
   resource indicators; prefer Client ID Metadata Documents [3][11]. Filter
   `tools/list` by grant for presentation, but check again on every event [7].
   Never pass a client token downstream (principle 8) [12].

10. **Offer Code Mode as a generated, confined surface.** Generate the
    interpreter's API from the core schema, run it with no ambient network or
    filesystem, cap time, calls and output, and put authorization in each host
    function [32]. Hooks should emit audit events before and after every call.

11. **Default to read-only, ask on physical actions, rate-limit and audit.** A
    new client starts with read and discovery; write, control, lock, garage and
    HVAC need an explicit grant, with `ask` for physical actions. Put cooldowns
    and maximum rates on grants. Record principal, tool, argument digest (never
    secrets), status, latency and `traceparent` for every request, and expose an
    admin-only audit view (principle 10).

## Open questions

1. **Tool surface shape.** Options: one tool per thing/action; a small generic
   verb set; or a single `execute` tool over a generated API. Recommendation:
   generic verbs plus Code Mode; generate per-thing views only if testing shows
   better selection. This shapes every client's experience, so it is a product
   decision.

2. **Which MCP revisions to support.** Options: 2026-07-28 only; a dual-era
   adapter for 2025-11-25; or a translation shim. Recommendation: native
   2026-07-28, a compatibility adapter for 2025-11-25 during a transition, and
   no session state in the core. The revision is breaking, so this cannot be
   deferred [2].

3. **Where durable MCP state lives.** Options: the MCP adapter's memory; the
   storage adapter; a dedicated task adapter. Recommendation: subscriptions in
   adapter memory, tasks and replay in storage when installed, and start-from-now
   with `truncated: true` when not. This preserves principle 8 but means a task
   cannot survive a restart without storage.

4. **Whether to support MCP Apps.** Options: no; client-only; core-rendered.
   Recommendation: client-only, as an adapter, never in the core (principle 9).
   Its security model is a sandboxed iframe controlled by the host, which is the
   right place for it [18].

5. **Legacy sampling.** Options: bridge it; refuse it; implement it as an LLM
   adapter. Recommendation: refuse it in new code; use a labelled compatibility
   adapter if a customer needs it. Sampling is deprecated and scheduled for
   removal [3].

6. **Principals for devices and agents.** Options: borrow the owner's principal;
   mint a restricted service principal; give every device its own principal.
   Recommendation: one principal per device or agent, with explicit grants,
   because HA's voice-satellite failure shows what happens when a caller has no
   user [22]. An agent must never approve its own `ask`.

7. **How much event payload to send.** Options: the full event; a minimal
   envelope plus a fetch tool; a summary. Recommendation: minimal envelope plus
   fetch, as Events advises, to reduce prompt injection and token cost [16]. The
   full payload stays behind a grant and a read.

## Sources

1. https://modelcontextprotocol.io/specification/2026-07-28/index.md
2. https://modelcontextprotocol.io/specification/2026-07-28/changelog.md
3. https://modelcontextprotocol.io/specification/2026-07-28/deprecated.md
4. https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions.md
5. https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr.md
6. https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation.md
7. https://modelcontextprotocol.io/specification/2026-07-28/server/tools.md
8. https://modelcontextprotocol.io/specification/2026-07-28/server/resources.md
9. https://modelcontextprotocol.io/specification/2026-07-28/server/prompts.md
10. https://modelcontextprotocol.io/specification/2026-07-28/server/discover.md
11. https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/index.md
12. https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices.md
13. https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security.md
14. https://modelcontextprotocol.io/specification/2026-07-28/schema.md
15. https://modelcontextprotocol.io/extensions/tasks/overview.md
16. https://modelcontextprotocol.io/extensions/events/overview.md
17. https://modelcontextprotocol.io/extensions/overview.md
18. https://modelcontextprotocol.io/extensions/apps/overview.md
19. https://www.home-assistant.io/integrations/mcp_server/
20. https://www.home-assistant.io/integrations/mcp/
21. https://developers.home-assistant.io/docs/core/llm/
22. https://www.home-assistant.io/integrations/llm/
23. https://www.home-assistant.io/voice_control/voice_remote_expose_devices/
24. https://www.home-assistant.io/blog/2025/02/05/release-20252/
25. https://developers.home-assistant.io/docs/intent_conversation_api/
26. https://github.com/homeassistant-ai/ha-mcp
27. https://www.openhab.org/addons/integrations/mcp/
28. https://homey.app/en-us/news/introducing-the-homey-mcp-server/
29. https://blog.cloudflare.com/code-mode/
30. https://www.anthropic.com/engineering/code-execution-with-mcp
31. https://www.anthropic.com/news/advanced-tool-use
32. https://raw.githubusercontent.com/anomalyco/opencode/dev/packages/codemode/README.md
33. https://genai.owasp.org/llmrisk/llm01-prompt-injection/
