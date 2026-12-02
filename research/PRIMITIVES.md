# Core primitives (working draft)

Status: draft, revision 2 (2026-12-01). Judged against [PRINCIPLES.md](../PRINCIPLES.md).
Revision 2 applies the changes proposed in [SYNTHESIS.md][SYNTHESIS] section 2.4, adjusted by
the round-two topics (31 to 42) and the two reviews of the first Rust workspace. Items marked
**(rev 2)** are new or changed. Founder decisions are not taken here; see [SYNTHESIS.md][SYNTHESIS]
sections 4 and 8.

The test for every primitive: could you build a smart home, a car dashboard, a bank-feed
budget app, a robot controller, a monitoring system like Zabbix and a Zapier clone on it,
without adding anything to the core? If one of those needs a special case, the primitives
are wrong.

(rev 2) Neither research round nor the swarm's stress test found a need for a seventh
primitive. Bank feeds, backups, dashboards, cameras, energy and households all reduce to
adapters, schemas, routes and grants ([31], [36], [39], [38], [40], [41]).

## The six primitives

| Primitive | What it is | What it is not |
| --- | --- | --- |
| **Event** (rev 2) | An immutable fact: id, the source thing's id and the path it was emitted under, schema, bus time and bus sequence, the source's own time (untrusted, never used to order the bus), a quality marker (`observed`, `assumed`, `derived` or `predicted`), payload, and the causality envelope (invariant 2). | Not state. State is derived from events, except facts no event can rebuild (radio keys, cursors), which are adapter state. |
| **Path** (rev 2) | A name in one tree, e.g. `/home/hue/bridge-1/light-3`, in a fixed grammar (invariant 12), backed by a stable id that never changes. Every thing, adapter, person, agent and flow has one. | Not a fixed device type, not a display name, and not the identity: renaming or moving a path keeps the id, so routes, grants and history survive. |
| **Schema** (rev 2) | A named, versioned payload shape with a kind: `state`, `event`, `request` or `stream`, e.g. `brightness@1` (state) or `transaction.posted@1` (event). Things advertise which schemas they emit and accept. | Not a class hierarchy. A thing is the set of schemas it speaks. A capability repeated on one device, such as each gang of a switch, is a child thing. |
| **Adapter** (rev 2) | Something with inputs (events it consumes) and outputs (events it emits). It supervises child adapters, which get at most its grants. Separately, it binds the things it serves, and it can use another adapter's service (a shared MQTT connection, a radio, a scanner) through requests under its own grants. | Not a special kind of code: protocols, storage, the HTTP API, MCP, the flow engine and UIs are all adapters. Not a path prefix: who started an adapter and which things it serves are separate. |
| **Route** (rev 2) | A standing subscription: events matching a path pattern and a set of schemas go to that adapter, with a delivery class and an error policy (invariant 4). | Not a flow. Flows are built from routes. |
| **Grant** (rev 2) | Permission for a principal (a person, an adapter, an agent or a flow) to use a set of verbs on a path pattern and a set of schemas, with an optional expiry, rate limit and `ask` (invariants 8, 12, 13). | Not optional. The bus checks every event against grants. |

The core is only what holds these together: the path tree, the bus that routes events,
the schema registry, grant checks, and a supervisor that starts and restarts adapters.
It stores nothing (principle 8).

## How the hard cases reduce to these

- **Commands vs state.** (rev 2) A command is a `request` event. The owner answers through
  the lifecycle in invariant 6 (`accepted` or `queued`, optional `progress`, then
  `completed` or `failed`), each answer linked back by `caused_by` (ioBroker's ack flag,
  generalised). So "turn the light on", "the bridge took the request" and "the light is on"
  are three different events, never confused.
- **Push vs pull.** (rev 2) A poller is an adapter that turns a clock tick into a fetch and
  emits the same events a push source would. Flows can't tell the difference (principle 5).
  Every source adapter also emits `availability@1` (`up`, `down` or `stale`, with a
  reason) and keeps its own cursor. A webhook is usually a hint that triggers a fetch, not
  the data itself ([31], [37]).
- **Adapters on adapters.** (rev 2) Three relations, kept apart. Supervision: a Hue adapter
  starts a bridge adapter per bridge. Binding: the bridge adapter serves one thing per light,
  mounted wherever the user puts it. Service: Hue, Matter and ESPHome adapters share one mDNS
  scanner, and several adapters share one MQTT connection, through requests under their own
  grants. A transform adapter (unit conversion, renaming, a "virtual light" grouping three
  lights) subscribes to some things and emits as another. Stacks are graphs, not trees.
- **Flows.** (rev 2) A flow is data: routes plus a transform. The flow engine is an adapter
  that reads flow definitions and runs them. Zapier-style triggers and actions are routes in
  and request events out. Each flow is a principal with grants fixed at install, never its
  author's grants or the union of its endpoints' grants.
- **Storage and history.** (rev 2) A recorder adapter has a route for everything it is granted
  and answers query requests, filtered by the caller's own grants ([41]). Remove it and the
  system is purely real-time.
- **Current state.** (rev 2) Retained schemas in bus memory (invariant 5). A persistent
  cache is an optional adapter.
- **State no event can rebuild.** (rev 2) Radio keys, cursors and each adapter's map from
  natural keys (an IEEE address, a VIN) to ids live in a removable store adapter, not the
  core ([SYNTHESIS] 4.2, still open). A backup is an adapter too: a barrier event, one sealed
  export per adapter as a long request, and a manifest keyed by id and generation ([36]).
- **APIs and agents.** (rev 2) The HTTP API, MCP and the CLI are adapters that translate
  their protocol into events and requests, so they all see exactly the same system. All are
  generated from one schema definition. A live view may drop events and says so; a replay
  view takes a cursor ([32]). An agent is a principal with grants, like any adapter, and its
  session carries taint (invariant 9).
- **Inbound reachability.** (rev 2) An ingress adapter is the only thing that listens on a
  public interface. Each public name (a webhook URL, an OAuth redirect, a telemetry
  endpoint) maps to one grant: a principal, a pattern, schemas and a rate. What arrives
  through it is `external_untrusted` ([35]).
- **People and households.** (rev 2) A person is a thing, a principal is who acts, and an
  account is an external login; a person can have several accounts and a guest none. Roles
  are grant bundles the policy adapter compiles; a guest is a principal with an expiry ([41]).
- **Rendering.** (rev 2) A client draws any schema from its kind and standard annotations
  (title, unit, range, enum labels); an adapter may add optional `presentation@1` hints. A
  dashboard is a record, not a primitive ([39]).
- **Time.** A clock adapter emits ticks; schedules are routes on ticks.
- **Video and other big streams.** (rev 2) The event carries a handle id for an out-of-band
  stream; the bus never carries the bytes or a usable token (invariant 10).
- **Many Totems.** A federation adapter bridges two buses, mapping paths across them.
  Hub plus edge nodes is the same thing. (rev 2) A peer's things mount under a local prefix
  such as `/peers/<name>/`; instance names never appear in grants ([34]).

## Examples

- **Car:** (rev 2) a Tesla adapter serves `/cars/model-y`, emits `battery@1` and
  `location@1`, and accepts `lock.request@1`. The car may answer `accepted` at once and
  `completed` minutes later; a `timeout` means the outcome is unknown, so a flow re-reads the
  lock state before it reports. Nothing car-specific exists in the core.
- **Bank feed:** (rev 2) a provider adapter holds the credential and the cursor, starts one
  adapter per login (a connection), and binds one thing per account at
  `/money/<provider>/<connection>/<account>`. The account emits a retained `balance@1` and the events `transaction.pending@1`,
  `transaction.posted@1`, `transaction.corrected@1` and `transaction.removed@1` on a
  `reliable` route with idempotency keys. Transactions are `private` and
  `external_untrusted`: a merchant name is a string an attacker chooses ([31]). A budget flow
  routes posted transactions to a notification adapter.
- **LLM:** (rev 2) an adapter that subscribes to events it is granted and emits request
  events, with every one logged, so "it drives things for you" is just another principal. It
  sees a `private` schema such as a voice transcript only if its grant names it. Once it has
  read untrusted text (a calendar title, a merchant name), its session is tainted and
  physical-safety grants refuse its requests.

## Invariants on the six

A break-test across the six benchmark apps found no need for a seventh primitive, but
failure modes the definitions above must close. (rev 2) Round two and the two code reviews
([review-1], [review-2]) added invariants 12 to 14 and tightened most of the others. A review
finding appears here only where it exposed a gap in the spec, not just a bug in the code.

1. **Identity is not the path.** (rev 2) Every thing has an immutable 128-bit, time-sortable
   id plus a generation counter (decision 1). Paths are mutable mounts on that id, and one
   thing can have several (`/adapters/hue/...` and `/rooms/kitchen/...`). Grants, routes and
   history pin to the id, so swapping a bulb or reusing a slot never silently hands old
   grants to a new device. An emitter names a path; the bus resolves the id and rejects a
   mismatch, so no adapter can speak for another thing ([review-1] C1). Mounting changes
   which grant patterns match, so it needs a grant and emits an event the policy adapter can
   ask about or veto ([SYNTHESIS] C6).
2. **Events carry a causality envelope.** (rev 2) `trace_id`, `caused_by`, a correlation id,
   a hop count the bus decrements and enforces, the ids of buses already visited (for
   federation), the emitting principal and provenance. An emitter supplies only `caused_by`,
   the correlation id, the source time, the quality marker and the payload. The bus writes
   every other field and ignores any value an emitter supplies, because an emitter that can
   set its own hop count or visited list can defeat the loop checks ([review-1] M3;
   [swarm-arch] §3.5.1). This stops multi-hop loops without the core storing anything.
3. **Grants can rate-limit, and so can things.** (rev 2) A grant can carry a cooldown or max
   rate (for example one request per 5 minutes on `/home/hvac/**`). Per-grant limits do not
   bound a thing that two grants can reach, so a thing can also carry an actuation budget that
   holds across every grant: two legal flows can't chatter one relay at the sum of their
   budgets ([swarm-sec] §5.5; [41]). Who sets a thing's budget is policy ([SYNTHESIS] 4.4).
4. **Routes carry a delivery class and an error policy.** (rev 2) `latest` (drop old, never
   block: sensors, robot IMUs) or `reliable` (at least once with an idempotency key scoped to
   the emitter: bank transactions, audit). A `reliable` route is refused when no spool is
   installed. Every route says what happens on failure: fail fast, retry, or park to a
   dead-letter path. Backpressure is per route: a route that falls behind is marked lagged,
   parked or disconnected, and the bus emits an event with the count. One slow subscriber
   never fails an emit, delays other subscribers or blocks a response ([review-2] N1; [32]).
   The two classes cost nanoseconds and milliseconds per event respectively, so neither can
   be the other's default ([33]).
5. **Retained schemas close the boot race.** (rev 2) A `state` schema can be marked
   `retained`; the bus keeps only the latest event per (id, schema), in memory and only for
   registered things, and hands it to new subscribers marked as a replay. Only facts from
   the thing's owner update it; a response on the same schema never does (found as a real
   race in the counter helper, fixed in core d8a8413). It hands the value to new subscribers so a restart does
   not fire change-triggered flows. Any bookkeeping the replay needs is bounded
   ([review-2] N2). It is never written to disk, so the core still stores nothing.
6. **Requests have a lifecycle, and the bus answers failures.** (rev 2) A request carries a
   correlation id, an acceptance deadline and an optional completion deadline. The owner
   answers `accepted` (or `queued` for a sleeping device), optional `progress`, then one
   terminal `completed` or `failed`. `completed` means the owner saw the result (a report or
   a read-back), not that the transport took the write ([40]). The bus rejects with
   `no_route`, `denied`, `rate_limited` or `timeout`, and `timeout` means the outcome is
   unknown. Only the thing's owner may answer, an answer must match requester, thing and
   correlation id, and only the bus emits rejections ([review-1] H2). A request past its
   deadline is never delivered. Long jobs (an export, a firmware update, a charge session)
   use the same lifecycle.
7. **Grants cover the sandbox, not just the bus.** An adapter's grants also set its network
   egress (domains, CIDRs), USB/BLE/mDNS handles and filesystem. A bulb adapter can't
   port-scan the LAN. (rev 2) Listening is a sandbox capability too: only an ingress adapter
   gets a public socket, and its manifest says whether it terminates TLS or passes it
   through ([35]).
8. **Grants are allow, deny or ask.** (rev 2) Deny wins and the default is deny. `ask`
   suspends the request until a human principal other than the requester approves it; an
   approval from an LLM or a tainted session is refused, and an unanswered `ask` expires and
   denies ([review-1] C3). Which humans may approve is a founder question (below). Delegation
   is monotonic: on any target, a child's effect is at most its parent's, and the parent's
   expiry, rate limits, `ask`, taint rules and id pins carry down with it; revoking the
   parent revokes the child ([review-2] H1). The supervisor derives a child's principal from
   its parent's; an adapter never picks its own, and a stopped adapter's grants go with it
   ([review-1] C2, M9).
9. **Events carry provenance.** (rev 2) `human`, `adapter`, `external_untrusted` or
   `llm_derived`, stamped by the bus from the emitting principal's registered kind, never
   claimed by the emitter, and inherited along `caused_by`. `human` means an authenticated
   person; a shared tablet or an unrecognised voice is not one ([41]). Taint also follows the
   session: once an agent session has read untrusted input, everything it emits is tainted,
   whether or not it sets `caused_by`. A missing, unknown or evicted cause never counts as
   clean ([review-2] C4; [swarm-sec] §6.6). Physical-safety grants (locks, garage, HVAC) can
   refuse tainted requests. Adapters split trusted structure from untrusted text into
   separate schemas (a meeting's times apart from its title) so taint stays precise ([37]).
   This is the main defence against prompt injection through a calendar title or a BLE
   device name.
10. **Stream handles are redeemed, not carried.** (rev 2) An event carries a handle id, never
    a usable token or URL, so a stored event is not a key. A granted principal redeems the id
    for a short-lived token bound to its grant epoch, and the stream proxy checks it for the
    whole session, so revoking a grant kills a live stream. A renderer that cannot
    authenticate (a speaker, a cast receiver) gets a URL bound to one player session ([38]).
11. **Secrets stay off the bus; sensitive data is labelled.** (rev 2) Secrets (keys, tokens,
    OAuth codes, a PIN a person types) are never events; they reach only the owning adapter
    or the vault (decision 6). Sensitive data uses two separate schema labels. `ephemeral`
    means live only, never delivered to storage: auth handshakes, discovery candidates,
    precise location if the user chooses. `private` means never delivered to an LLM adapter
    unless a grant names the schema, and that grant is the user's consent: voice
    transcripts, transactions, camera events. Whether a subscriber counts as storage, LLM or
    standard is fixed per principal at install, never chosen per route; responses are
    checked like any other event; unregistered schemas are rejected, and registering one
    needs a grant ([review-1] C5).
12. **One pattern grammar for routes and grants.** (rev 2) Path segments are lowercase ASCII
    letters, digits, `-` and `_`, starting with a letter or digit: no empty segments, no
    trailing slash, no escaping, about 16 segments at most. Display names ("Küche", "Anna's
    room") are data, and no provider or discovered string ever becomes a segment. A pattern
    has two wildcards: `*` is exactly one segment, and `**` is zero or more segments, only at
    the end, so `/rooms/spare/**` includes the room itself. The schema is a separate axis,
    never part of the path. This is the subset that maps reversibly onto NATS, Zenoh and MQTT
    names ([34]).
13. **Grants anchor to ids and resolve at check time.** (rev 2) A grant pattern is stored
    against the id named by its longest literal prefix and re-resolved when the mount tree
    changes: a rename keeps the grant, a deleted anchor fails closed, and a new mount is a
    granted widening (invariant 1). A deny covers everything below it, including things
    mounted later. When several grants match, their constraints combine and the strictest
    wins. A grant can carry `not_after`, checked by the core, so a cached grant cannot
    outlive a crashed policy adapter ([41]). Roles, rooms as relations, presence and
    households compile into grants in the policy adapter; the bus never evaluates a graph
    ([34]).
14. **The hot path is in-process and indexed.** (rev 2) Published costs put an in-process
    channel handoff or wasm call at hundreds of nanoseconds, a local gRPC call at about
    100 µs, and one SQLite commit per event on a Pi SD card at roughly 11 a second on a
    pessimistic reading ([33]). So route and grant patterns compile once into indexes and the
    per-event check is a lookup; a payload is shared, not copied, per subscriber; adapter
    boundaries carry batches; and nothing on the hot path waits on a disk. None of these
    figures is a Totem measurement yet.

## Decisions so far

1. **Stable ids.** Every path is backed by a stable id. Paths are names for people and agents;
   ids are what events, routes, grants and history point at, so a rename or a move breaks
   nothing. Replacing hardware mints a new id unless the user explicitly migrates the old one,
   so a new device never inherits an old device's grants. Ids are UUIDv7 or ULID: 128-bit
   and time-sortable. (Decided with Ryan.)
   - (rev 2) Clarification: a grant pinned to an id never moves to the replacement. A
     subtree grant covers whatever is mounted inside it, so mounting the replacement there
     is a granted act the policy adapter sees (invariants 1 and 13), and policy should grant
     locks, cameras and money per id ([41]). Open question 2 covers what a subtree grant
     should follow.
2. **Last values: retained schemas in bus memory** (invariant 5). Full history and any
   persistent cache stay removable adapters.
3. **Grant enforcement and a small fail-closed grant cache live in the core; policy lives in an adapter.** The bus must check every
   event, so the check is core and fast. Who gets which grants (rules, asking the user,
   agent approval) is decided by a policy adapter that writes grants. If the policy adapter
   crashes or is removed, the core keeps enforcing the last compiled grant table and fails
   closed on `ask` and unknowns. The policy adapter can never raise its own grants; only the
   root human principal can. (rev 2) Because the core keeps enforcing a cached table, it
   also enforces each grant's expiry (invariant 13).
4. **Request/response uses events.** (rev 2) A request is an event with a correlation id, and
   every answer in the lifecycle (invariant 6) is an event caused by it. No separate call
   primitive. `ask` has the same shape: an approval request with a deadline, answered by an
   approval event linked by `caused_by` ([32]).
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
   - (rev 2) Secrets never travel as events (invariant 11). In a backup, each adapter seals
     its own section, so the backup adapter never sees a radio key in the clear ([36]).
7. **Grant pattern language** (rev 2, proposed): invariants 12 and 13. This closes the old
   open question 1 except for the verb set (open question 1 below). It needs a decision
   record, together with the wire layout `totem/<instance>/<schema>/<path…>` that [34]
   proposes for NATS, Zenoh and MQTT.

## Open questions

1. **Grant verbs.** (rev 2, narrowed from the old question 1) [SYNTHESIS] C7 and [34]
   propose `observe`, `request`, `configure` and `admin`; the first Rust workspace uses
   emit, receive, request, spawn and mount. The chosen set must say which verb covers
   emitting on a thing an adapter serves, and which covers starting a child.
2. **Does a subtree grant follow the furniture?** (rev 2) Resolving at check time means a
   lamp mounted in the guest room later is covered; freezing at issue means no grant widens
   without a fresh decision. [34] recommends check time, and that a thing moved out of a
   subtree leaves the grant. The answer also settles hardware replacement under glob grants
   ([review-2] H3).
3. **Budgets.** (rev 2) [33] recommends publishing a target of 5,000 events/s sustained with
   p99 under 1 ms on a Pi 5-class board and 50,000 on x86, with a checked-in harness, and
   choosing the bus encoding by measurement. It also asks how durable `reliable` is on
   flash: a sync per event, or batched commits with the loss window stated in seconds.
4. **How a typed secret travels.** (rev 2) Invariant 11 keeps a PIN or setup code off the
   bus, but the channel from a client to the owning adapter is not specified yet.
5. **Fusion.** (rev 2) Child things now cover repeated capabilities from one adapter. Two
   adapters serving one physical thing (cloud and OBD on one car, local and cloud on one
   battery) are still open: slots or linked things, never an automatic merge
   ([SYNTHESIS] 4.1; [40]).
6. **Standard schema annotations.** (rev 2) Clients need title, unit, range, enum labels,
   metric kind (counter or sample) and writability to render an unknown schema ([39], [40]);
   third-party data needs licence and attribution ([37]). Risk is the exception: who owns it
   is [SYNTHESIS] 4.4.
7. **RULES.md rule 4** (rev 2) still says PINs ride `ephemeral` events that storage and LLM
   adapters never receive. It needs to match invariant 11.

**For the founders, not decided here** (rev 2): who may approve an `ask`, and whether the
root human is one person or a group ([41]); the licence, and whether copyleft adapters must
run out of process ([42]); non-root tokens; Phase 0 scope; the durability contract and
retention defaults ([SYNTHESIS] 4.2); risk ownership and how strict session taint is
([SYNTHESIS] 4.4). See [SYNTHESIS.md][SYNTHESIS] sections 4 and 8.

[SYNTHESIS]: SYNTHESIS.md
[review-1]: reviews/2026-12-01-d2b2c8c.md
[review-2]: reviews/2026-12-01-31c62d3.md
[swarm-arch]: swarm/architecture.md
[swarm-sec]: swarm/security-model.md
[31]: topics/31-bank-finance-feeds.md
[32]: topics/32-opencode-patterns.md
[33]: topics/33-performance-budgets.md
[34]: topics/34-path-grammar-grant-language.md
[35]: topics/35-ingress-remote-access.md
[36]: topics/36-backup-restore.md
[37]: topics/37-calendars-messaging-weather.md
[38]: topics/38-cameras-media.md
[39]: topics/39-clients-presentation.md
[40]: topics/40-energy.md
[41]: topics/41-households-multiuser.md
[42]: topics/42-legal-gpl-wasm-hap.md
