# Research synthesis, round one

Status: draft for the founders' build decision, written 2026-12-01. It covers
[PRINCIPLES], [RULES], [PRIMITIVES], [NOTES], the 30 topic files
([topics/README](topics/README.md)), the two earlier proposals ([opus], [neon]) and the
other team's swarm documents ([swarm-arch], [swarm-sec], [mind-meld]), which landed while
this was being written. Section 4.12 lists what the first Rust workspace (commit
`d2b2c8c`) already decides in practice.

How to read it:

- Topic files are cited by number: [04] is Zigbee, [26] is Home Assistant's pain points.
  Swarm documents are cited by name and section.
- Facts come from those files, which carry their own external sources. This file opened
  no outside URL. Where something is my inference or judgement, it says so.
- Nothing here changes the draft. Proposed edits to PRIMITIVES.md are in section 2.4.
  Founder choices are in section 4, starting with the five the swarm's [mind-meld] asks
  for. Until a decision record lands, PRIMITIVES.md is the source of truth.

## 1. Summary

1. **The six primitives hold up; no topic needed a seventh.** Discovery candidates, agent
   proposals, flow runs and robot actions all reduce to schemas plus request events
   ([24], [28], [13], [19], [30]), and the swarm's stress test reached the same result
   ([mind-meld] §4.3.1).
2. **Composition is the common case.** 629 of Home Assistant's 1,451 catalogue entries
   are hubs, Z-Wave is already a six-layer stack, and Zigbee is a network, device and
   endpoint tree ([01], [05], [04]).
3. **Push and pull stay hidden only if each adapter owns its cursor, freshness and
   availability.** A push source that goes quiet is ambiguous, so "unreachable" and
   "stale" must be events the adapter emits ([02], [07], [04], [09]).
4. **A command is a lifecycle, not a boolean.** Every protocol studied separates sent,
   accepted, queued, executed and unknown; ioBroker's single ack bit shows what breaks
   when one flag does all of that ([16], [05], [08], [19]).
5. **"The core stores nothing" works for the core but not for the system.** Radio keys,
   interview caches, cursors and waiting flows need a durable home, and both teams now
   put it in removable adapters ([04], [05], [02], [13]; [mind-meld] §4.4).
6. **Isolating adapters is the biggest structural win over Home Assistant, and it has a
   measured price.** HA runs 7,489 reported custom integrations in its own process; a
   call into a wasm component costs about 670 ns and into another local process 11 to
   100 µs, so adapters must batch ([26], [22], [17]).
7. **The mature protocol stacks are not written in Rust.** The Rust Zigbee, Z-Wave and
   Matter stacks are young; Z-Wave JS and zigbee-herdsman are permissively licensed and
   can run as sidecars ([04], [05], [06], [20], [25]).
8. **Start the Home Assistant bridge by talking to a running HA, not by hosting its
   code.** Hosting brings HA's shared dependencies, event-loop stalls and GPL
   dependencies such as zigpy; both teams defer it ([26], [25], [22]; [mind-meld] §4.6).
9. **Standards are good adapter vocabularies and poor core models.** Matter, ZCL, WoT
   Thing Descriptions and Brick map onto things, schemas and relations, but their central
   registries belong in adapters and data ([06], [23], [15], [14]).
10. **Agent safety comes from structure, not prompts.** Grants checked on the bus, `ask`
    for physical actions, provenance and session taint, rate limits, and proposals kept
    apart from requests; MCP is one projection of the bus ([21], [22], [28]; [swarm-sec]
    §6).

## 2. The primitives under pressure

### 2.1 The six-app test

PRIMITIVES.md asks whether a smart home, a car dashboard, a bank-feed budget app, a robot
controller, a Zabbix-style monitor and a Zapier clone can all be built with no core
special case. The research says yes for all six, but three needs recur that the draft
does not answer yet.

| App | What it leans on | What is missing | Special case? |
| --- | --- | --- | --- |
| Smart home | Adapter stacks, request and confirmation, retained state ([04] to [07]) | Network keys and interview caches with no storage; mesh bindings that never reach the bus; derived group state ([04], [05]) | No, once durable adapter state is settled |
| Car dashboard | Generic schemas (`position`, `locked`), grants on location ([08]) | Reads that wake the car and spend quota; outcomes unknown for minutes; push telemetry needs a public endpoint ([08]) | No, with a request lifecycle and an ingress adapter |
| Bank-feed app | A poller, `reliable` routes, idempotency keys ([02], [30]) | A durable cursor; provider time versus bus time; no topic on bank APIs (gap G1) | No, once cursors have a home |
| Robot controller | Stream handles, `latest` delivery, request, feedback and result ([19]) | Acceptance versus completion deadlines; per-call boundary cost; unmeasured bus latency ([19], [17]) | No, but performance is unverified |
| Zabbix-style monitor | Discovery lifecycle, availability, windowed state in a flow engine ([11]) | A home for windowed state; bounded queues with lag events ([11], [18]) | No |
| Zapier clone | Flow definitions, runs as events, an OAuth broker ([13], [10]) | Webhook ingress behind a home router; waits that survive restarts; dedupe keys ([02], [13]) | No, with durable state and ingress |

The three recurring needs are a durable home for adapter state (4.2), a request lifecycle
with more than one answer (C2), and inbound reachability for webhooks, OAuth redirects
and telemetry push, which no topic designed (gap G5).

### 2.2 The six primitives

**Event.** Confirmed: everything that works is event-shaped underneath, from HA's state
writes with context ([03]) to openHAB's bus ([14]) and Debezium's change envelope ([30]).
ioBroker shows state must come from confirmations, never commands ([16]). Challenged: the
envelope is too thin. Research asks for the source's own time beside bus time, so a
15-minute-old Android batch does not look live ([02], [09], [11], [27]); a per-source
sequence ([03], [18]); a quality marker for observed, assumed and derived values ([01],
[03], [04]); a replay marker ([07], [30]); and the source id rather than "source path"
([27]). The swarm envelope already carries most of this: bus sequence, hybrid clock,
quality, retention class, labels and trust ([swarm-arch] §3.1).

**Path.** Confirmed: protocol addresses are unstable everywhere. A Zigbee network address
is assigned at join ([04]), a Matter node id changes on re-commissioning ([06]), ROS names
are mounts ([19]), and ioBroker needs aliases because its path is the identity ([16]).
Challenged: grants match path patterns, yet a thing can have several mounts, so a new
mount can widen access ([22]). Meaning such as place and composition is a graph, best
carried as `relations@1` schema data ([23]). Path syntax must map reversibly onto NATS
subjects and Zenoh keys ([18], [19]), and no discovered name may be interpolated into a
path ([24]).

**Schema.** Confirmed: every closed vocabulary studied (HA's 44 entity platforms,
openHAB's 14 item types, six vendor driver models, Matter device types) is the coupling
Totem avoids ([03], [14], [15], [06]). Challenged: property, action and event are
distinct kinds in WoT TD, Matter and MQTT ([23], [06], [07]), and all three proposals
converged on four member kinds ([mind-meld] §3, C6); the draft marks requests only by
name. "A thing is just the set of schemas it speaks" cannot describe a two-gang switch,
and a retained value keyed by (id, schema) keeps only one gang ([04], [05], [06]).
Schemas also need standard annotations (unit, metric kind, risk, reporting hints),
namespaced vendor names and a backward-compatibility default ([23], [27], [28], [30]).

**Adapter.** Confirmed strongly by ioBroker, openHAB, telemetry pipelines, connector
frameworks and every Rust project with adoption ([16], [14], [12], [30], [20]).
Challenged: owning is not the only relation. One MQTT transport serves several sibling
adapters ([07]), one `mdns` scanner feeds Hue, Matter and ESPHome ([24]), and a car can
have a cloud adapter and an OBD adapter at once ([08]; [swarm-arch] §4.2). The manifest
needs declared children, ports, a config schema, a discovery request, runtime tier,
licence and credential requirements ([20], [12], [30], [24], [17], [25], [10]). Health
events need reasons ([14]), and each thing needs one visible owner ([14], [26]).

**Route.** Confirmed: flow triggers, MCP subscriptions and discovery matchers are all
routes ([13], [21], [24]). Challenged: every route needs an error and backpressure policy
with a dead-letter path ([30], [12], [18]); `reliable` needs a spool ([18], [30]); and
subscriptions need cursors that admit truncated history ([21]). [22] proposes patterns as
policy and epoch-bound handles as enforcement.

**Grant.** Confirmed by object-capability systems, wasm link-time imports and Matter's
ACLs, with HA as the counter-example ([22], [17], [06]). Challenged: the verbs (emit,
receive, request) differ from [22]'s `observe`, `request`, `configure` and `admin`.
Flows must be principals, or a flow runs with the union of its endpoints' grants ([22],
[13]). Agents need their own expiring, task-scoped principals ([22], [21]). Per-grant
rate limits do not bound a thing that two grants can reach ([swarm-sec] §5.5).

### 2.3 The eleven invariants

| # | Invariant | Confirmed by | Challenged by | Change |
| --- | --- | --- | --- | --- |
| 1 | Identity is not the path | [04], [06], [19], [23], [27] | Mounts can widen grants ([22]); one device via two adapters ([07], [08]) | C6; 4.1 |
| 2 | Causality envelope | ioBroker's loop bug ([16]); bridge loops ([19]) | Emitters must not write causality fields ([swarm-arch] §3.5) | Adopt |
| 3 | Grants rate-limit | Cooldowns and dwell ([28]); radio queues ([04]) | Daily provider quotas ([08]); budgets must be per thing ([swarm-sec] §5.5) | 4.4 |
| 4 | Delivery class | At-least-once plus idempotency is the ceiling ([30], [02]) | No spool; no error policy ([18], [30]) | C8 |
| 5 | Retained schemas | Late subscribers ([05], [21]); ioBroker ([16]) | Replays must not fire flows ([07]); candidates have no id ([24]) | C10 |
| 6 | Deadlines and rejections | Correlation everywhere ([07], [19], [21]) | Acceptance versus completion ([19]); timeout means unknown ([08]); `queued` ([05]) | C2 |
| 7 | Grants cover the sandbox | [22], [17], [24] | Radio adapters cannot be wasm yet ([17]) | 4.6 |
| 8 | Allow, deny or ask | Elicitation ([21]); human-only S2 approval ([05]) | Nobody home ([22]); unattended runs ([neon]) | `ask` expires and denies on timeout |
| 9 | Provenance | [22], [21], [13], [24] | Clean arguments can carry injected intent ([swarm-sec] §6) | 4.4 |
| 10 | Stream handles | [17], [18], [19], [28] | Nothing found | None |
| 11 | Ephemeral schemas | [10], [24], [28] | Voice needs transcripts in an LLM ([28]); secrets belong off the bus ([05], [10]) | C5 |

### 2.4 Proposed changes to PRIMITIVES.md

In priority order. Each quotes the current wording.

**C1. Widen the event envelope.** Current: "An immutable fact: id, source path, type,
time, payload, and the id of the event that caused it." Proposed: "An immutable fact: id,
source id and the path it was emitted under, schema, bus time and sequence, the source's
own time (untrusted, never used to order the bus), a quality marker (`observed`,
`assumed` or `derived`), payload, and the causality envelope." Evidence: [02], [09], [27],
[01]; [swarm-arch] §3.1.

**C2. Give requests a lifecycle.** Current invariant 6: "Request events carry a
`correlation_id` and `deadline_ms`; the bus itself emits `request.rejected` with
`no_route`, `denied` or `timeout`". Proposed: "Request events carry a `correlation_id`,
an acceptance deadline and an optional completion deadline. The owner answers
`accepted` (or `queued` for a sleeping device), optional `progress`, then one terminal
`completed` or `failed`. The bus rejects with `no_route`, `denied`, `rate_limited` or
`timeout`, and `timeout` means the outcome is unknown." Evidence: [19], [08], [05], [16];
the swarm already answers `Accepted` then a settlement ([swarm-arch] §3.3).

**C3. Give schemas a kind; make repeated capabilities child things.** Current: "Not a
class hierarchy. A thing is just the set of schemas it speaks." Proposed: "...A thing is
the set of schemas it speaks, and each schema declares its kind: `state`, `event`,
`request` or `stream`. A capability repeated on one device, such as each gang of a switch,
is a child thing." Evidence: [23], [06], [07], [05]; [mind-meld] §3 C6. See 4.1 for the
swarm's slot alternative.

**C4. Separate supervision from addressing.** Current: "It can own a subtree of paths
and start child adapters." Proposed: "It supervises child adapters, which get at most its
grants. Separately, it binds the things it serves; it can also use another adapter's
service (a shared MQTT connection, a radio, a scanner) through requests under its own
grants." Evidence: [07], [24], [30]; [swarm-arch] §4.2.

**C5. Split "ephemeral" and keep secrets off the bus.** Current invariant 11: "The bus
never delivers ephemeral events to storage or LLM adapters, even ones subscribed to
`/**`." Proposed: `ephemeral` means never delivered to storage; a separate `private`
label means never delivered to an LLM adapter unless a grant names the schema. Secrets
never travel as events, and a code a person types reaches only the owning adapter. This
fixes the voice pipeline ([28]), matches decision 6, and needs RULES.md rule 4 to match.
The swarm's sticky labels could carry `private` ([swarm-arch] §3.1).

**C6. Make mounting a granted act.** Current invariant 1: "Grants, routes and history
pin to the id". Proposed addition: "A path pattern in a grant resolves to ids when
checked. A new mount can change which grants match, so mounting needs `admin` and emits
an event." Evidence: [22]; `d2b2c8c` already checks a mount verb at both ends.

**C7. Name grant verbs; make flows principals.** Current: "Permission for a principal
(any path) to emit, receive or request on a pattern of paths and schemas." Proposed:
"Permission for a principal (a person, an adapter, an agent or a flow) to `observe`,
`request`, `configure` or `admin`...", and in the Flows bullet: "Each flow is a principal
with grants fixed at install, never its author's or the union of its endpoints'."
Evidence: [22], [13]; [mind-meld] §3 C9.

**C8. Say what reliable needs.** Current invariant 4: "`reliable` (at least once with an
idempotency key: bank transactions, audit)". Add: "A `reliable` route is refused when no
spool is installed. Every route has an error policy (fail fast, retry, or park to a
dead-letter path), and the bus emits an event when it drops or parks." Evidence: [18],
[30], [12].

**C9. Make availability part of push versus pull.** Current: "A poller is an adapter that
turns a clock tick into a fetch and emits the same events a push source would." Add:
"Every source adapter also emits `availability@1` (`up`, `down` or `stale`, with a reason)
and keeps its own cursor." Evidence: [02], [04], [07], [09], [14].

**C10. Mark retained replays.** Current invariant 5: "...and hands it to new
subscribers." Proposed: "...and hands it to new subscribers marked as a replay, so a
restart does not fire change-triggered flows." Evidence: [07], [30].

**C11. Remove the stale current-state bullet.** Current: "**Current state.** Also an
adapter (a cache of the last event per path and schema)... (Open: ship it by default.)"
Invariant 5 and decision 2 replaced it. Proposed: "Retained schemas in bus memory
(invariant 5); a persistent cache is an optional adapter."

## 3. Adapter stacking in practice

Each stack reads bottom to top. The last column flags what the draft's single "owns"
relation does not cover.

| Ecosystem | Stack, bottom to top | Secret held by | Does not fit cleanly |
| --- | --- | --- | --- |
| Zigbee ([04]) | Serial transport; network adapter per coordinator (EZSP or ZNP host); device adapter per IEEE address; endpoint child things. Beside it: converter and OTA adapters. Groups are things. | Network adapter: network key, coordinator backup | Bindings run in the mesh, off the bus. Group state is derived. No reporting configured, no event. Keys need durable state. |
| Z-Wave ([05]) | Transport (serial, TCP, ESPHome proxy); controller (keys, NVM, inclusion); network (mesh or Long Range); node; endpoint; command-class codecs; values. Z-Wave JS can sit behind the Serial API seam. | Controller: S2 keys, DSKs | A Node sidecar. Inclusion needs a person within 240 seconds. Losing keys means re-including every device. |
| Matter and Thread ([06], [29]) | `thread-network` and `otbr` beside `matter-controller`; node thing; endpoint child things. `matter-bridge` is a separate outbound adapter. | Controller: fabric credentials | Node ids change on re-commissioning. The outbound bridge needs certification. |
| MQTT ([07], [19]) | `mqtt` transport, external broker; convention adapters (HA discovery, Homie, Sparkplug) or vendor adapters (Zigbee2MQTT, Tasmota, Valetudo); things. | Transport: broker login | One transport, many sibling users (C4). Retained replays must not fire flows. Discovered things need a TTL. |
| ESPHome ([07], [24]) | One persistent protobuf connection per device, found through `mdns` candidates; entity things. | Device adapter: PSK | Fits. A device that also speaks MQTT appears twice. |
| Cars ([08]) | Account adapter (OAuth); vehicle adapter per VIN over cloud polling, Fleet Telemetry or Bluetooth; a separate signer adapter for the command key. OBD: serial, ELM327, PID decoder; CAN separate and read-only. | Account and signer adapters, per installation | Reads can wake the car and spend quota. Push needs a public mTLS endpoint. Tesla and Smartcar can both expose one VIN. |
| Phones and presence ([09]) | Phone bridge (HA mobile-app compatible); device, sensor and notifier things. BLE: radio, decoder, identity (IRK), range, presence adapter, person thing. | Phone and push adapters | The phone must reach Totem. A person is a thing linked to a principal. iOS reports moves of 500 m or more, at most every five minutes. |
| Cloud accounts ([10], [01]) | Credential broker and egress broker; account adapter per login; child things per resource. | Broker; adapters see `secret://` handles | OAuth redirects and webhooks need ingress. Who registers the OAuth client is open. |
| HA bridge ([26], [03]) | `ha-link` over HA's WebSocket API; mapping data from domain and device class to schemas; entity things with a device parent. | Bridge: a broad HA token | All bridged integrations share one grant ([22]). HA automations stay in HA. |
| Discovery ([24]) | `mdns`, `ssdp`, `dhcp`, `ble`, `usb` emit `discovery.candidate@1`; a protocol adapter claims one and creates the thing. | None | Candidates have no id, so invariant 5 cannot retain them. |

Three patterns run through the table. Stacks are graphs, not trees, because transports
and scanners are shared (C4). Identity is minted where something stable is read (an IEEE
address, a VIN, a fabric and node id), and that mapping must persist (4.1, 4.2). And some
layers run outside the Rust process, so stacking must cross a process boundary (4.6).

## 4. Decisions for the founders

Sections 4.1 to 4.5 are the five decisions in [mind-meld] §9, with evidence from both
teams. The rest are calls the round-one research raises. Each ends with my
recommendation.

### 4.1 Identity and addressing ([mind-meld] decision 1)

- **Options.** (a) A stable id with mutable path mounts (PRIMITIVES.md, [opus], [neon],
  final swarm). (b) The path as identity (one swarm track, rejected by its own review).
  Sub-choices: repeated or multi-source capabilities as child things ([05], [06]), typed
  slots on one thing ([neon]; [swarm-arch] §4.2, §4.8.4) or separate things joined by a
  `same_as` link ([07], [08]); and ownership as a path prefix (PRIMITIVES.md,
  `d2b2c8c`) or as a slot binding with supervision kept separate ([swarm-arch] §4.2).
- **Evidence.** Protocol addresses are unstable ([04], [06], [19], [16]). Two round-one
  topics reject automatic merges ([07], [08]). The swarm shows fusion is a graph: a cloud
  adapter and an OBD adapter on one car have different supervision parents. Both teams
  leave open how an id survives a restart with no storage ([03]; [mind-meld] §9).
- **Recommendation.** (a), with supervision separate from addressing (C4). Child things
  for repeated capabilities from one adapter; slots only when two adapters serve one
  physical thing, and only after the user confirms the link, never by automatic match on
  a serial or MAC. Keep each adapter's natural-key-to-id map as durable adapter state so
  ids survive restarts. Adopt the swarm's test: move a plug between rooms and show flows,
  grants and history unchanged.

### 4.2 The principle 8 durability contract ([mind-meld] decision 2)

- **Options.** (a) Strict stateless only. (b) Two removable contracts, a lossy
  `EventSink` and an atomic `CommitStore`, with a `realtime` profile (no storage, meant
  to be tested in CI) and a `standard` profile (both, shown at onboarding). (c) A store bound into the
  kernel ([opus], [neon]). Round one adds (d) a narrow core key-value API ([02]) and (e)
  adapter-owned stores ([04], [05]).
- **Evidence.** Keys, cursors, caches and waits need durability ([04], [05], [02], [13]),
  and three topics refuse durable flows or reliable routes without storage ([13], [18],
  [30]). The swarm found that a lossy sink cannot be an outbox: a crash then double-fires
  or loses a timer ([mind-meld] §4.4). HA's history features depend on its recorder
  ([26]). Retention proposals differ: 10 days raw ([26]), 7 days raw ([11]), or raw 7
  days, 5-minute aggregates 30 days and hourly for ever ([27]). Audit wants its own
  store with no rolling expiry ([27], [10]).
- **Recommendation.** (b), which both teams reach. Cursors live in the `CommitStore`
  when present and in memory otherwise ([swarm-arch] §3.3), and durable flows refuse to
  start without one. Add audit as a separate adapter. The founders must rule on two
  things: whether a non-rolling store for grants and config fits principle 8's last
  sentence, and the default retention windows (I would start from [27]).

### 4.3 Credential custody and egress ([mind-meld] decision 3)

- **Options.** (a) An in-process vault with leases ([opus], [neon]). (b) A vault and a
  per-family credential broker as separate confined processes; adapters use secrets
  without reading them; brokered egress by default ([swarm-sec] §3). (c) Adapter-held
  TLS by default. (d) No cloud credentials. Separately, for boards without a hardware
  root: store no secret at rest and re-pair after restart (`NoSealedSecrets`,
  [swarm-sec] §3), or an exportable key with a passphrase by default ([10]).
- **Evidence.** PRIMITIVES.md decision 6 already breaks the exfiltration triangle with
  handles and egress injection, and [22] puts egress outside the adapter. The swarm's
  red team showed a vault in the hub's address space leaks through core dumps. Round one
  shows the cost of losing radio keys: every Z-Wave device must be re-included ([05]),
  and Zigbee needs the network key and coordinator backup ([04]).
- **Recommendation.** (b); it is decision 6 carried to its end. But do not apply
  `NoSealedSecrets` to radio keys on stock boards: re-including every device after a
  power cut would make the product unusable (inference from [04], [05]). Let cloud
  tokens follow it, since re-authorising is a prompt, and give radio keys a
  passphrase-protected exportable backup per [10]. Founders decide whether a first-party
  hub requires a hardware root.

### 4.4 Risk, safety and agent authority ([mind-meld] decision 4)

- **Options.** (a) Policy over self-declared schema metadata ([opus], [neon], [28]'s risk
  annotation, `d2b2c8c`'s `Critical` class). (b) A kernel safety module. (c) Owner-signed
  risk bindings with a standard-trait floor, per-thing actuation budgets, interlocks in
  the owning adapter, and session-level taint ([swarm-sec] §5, §6).
- **Evidence.** [22] wants the irreversible-action list owned by policy so an adapter
  cannot opt out by omission, and [21] says annotations are hints, not authorisation.
  The swarm's red team showed an unlock labelled `comfort` defeats (a), two compliant
  flows can chatter one relay unseen by per-grant limits, and clean arguments can carry
  an injected intent ([mind-meld] §5, §9). [28] found proactive assistants in the market
  have retreated to opt-in or convenience-only automation.
- **Recommendation.** (c). It matches [22] and closes two holes in the invariants:
  invariant 3 does not bound a thing, and invariant 9's `caused_by` taint misses intent.
  Keep [28]'s three autonomy modes as the user-facing setting, and start new agents on
  `observe`. Open: who curates the standard-trait table, and how strict session taint is
  for an assistant that reads your email ([mind-meld] §8, item 12).

### 4.5 The trust pipeline and the Phase 0 cut ([mind-meld] decision 5)

- **Options.** Pipeline: (a) human review; (b) automated, accepting publisher-run steps;
  (c) registry-run deterministic gates with an advisory model audit; (d) sandbox,
  provenance and revocation only. Phase 0: the swarm's list ([mind-meld] §7), [opus]'s
  phase 0, or something smaller.
- **Evidence.** HA now routes new integrations to an unaudited Marketplace ([26]). Round
  one asks for Sigstore signing, a TUF index, a capability-diff gate, licence fields and
  a maintainer-of-last-resort rule ([22], [25], [16]). The swarm's Phase 0 is: kernel,
  Rust-first codegen, WASI 0.2, one Tier 2 encoding, SQLite `EventSink` and
  `CommitStore`, the zero-storage CI profile, host egress, the hardened enforcement point,
  `mqtt-ha-discovery`, `ha-link`, a pure flow reducer with `simulate`, and local signature
  checks, with no public registry. Round one points at the same first adapters: users
  want the integrations they already search for ([20]), and MQTT devices need no Python
  ([07]).
- **Recommendation.** (c), falling back to (d) openly, and no public registry in Phase 0;
  both teams agree. Take the swarm's cut and add one cloud poller with a cursor (a bank
  feed or weather), so principle 5 and the bank-feed app are tested from day one. Exit
  checks: switching a source between poll and push needs no flow edit ([02]); the system
  runs with storage removed; an agent's lock request waits on `ask` and its cause chain
  explains it; an ephemeral event never reaches storage. If three months is too short,
  my judgement is to defer lanes and the actuation ledger before the egress firewall,
  which protects every install from day one.

### 4.6 Adapter runtimes, schema source and wire protocol

- **Options.** Runtime: built-ins native and third-party in wasm or a process ([17],
  [22], all three proposals); everything isolated ([26]); in-process and Rust only
  ([20]). Schema source: Rust types ([opus], swarm Phase 0, `d2b2c8c`) or WIT ([17]).
  Wire: JSON-RPC over stdio ([17]), framed CBOR-RPC over a Unix socket ([swarm-arch] §5),
  or gRPC ([neon]).
- **Evidence.** WASI lacks USB, BLE and radios ([17]); copyleft adapters must run out of
  process ([25]); JSON-RPC over stdio measured about 20 µs at the median per 1 KiB call
  ([17]). The swarm wants one encoding for a two-person team and canonical CBOR for
  stable idempotency keys ([swarm-arch] §3.4).
- **Recommendation.** Built-ins native behind the public contract, third-party code
  isolated. Rust-first schema now, as three sources already do. For the wire, run the
  swarm's spike with Python and Node peers and pick on measured p50 and p99; whichever
  wins, `d2b2c8c`'s JSON payloads must match it.

### 4.7 Home Assistant bridge

- **Options.** (a) Mirror a running HA over its WebSocket API. (b) Host integrations, as
  a real headless HA core per dependency closure ([opus]) or a Python shim ([neon]). (c)
  HA Core as a sidecar ([26]).
- **Evidence.** [26] says API first, sidecar second, never in-process; [25] flags GPL
  dependencies; [22] notes bridged integrations cannot get their own grants. The swarm
  defers both worker types past Phase 1 and estimates 250 to 450 MB per worker,
  unmeasured ([mind-meld] §4.6).
- **Recommendation.** (a). Record that the brief's hosting requirement is deferred, not
  dropped. When hosting comes, the real-core worker matches [26]'s "sidecar second".

### 4.8 Native radio stacks or sidecars

- **Options.** Zigbee: a Rust NCP host ([04]), a zigbee-herdsman sidecar ([25]), or
  Zigbee2MQTT over MQTT ([07], [opus]). Z-Wave: a Z-Wave JS sidecar ([05]). Matter:
  controller first ([06]), bridge only ([20]), or a Thread border router first ([29]).
- **Evidence.** Z-Wave JS carries 2,411 device files under MIT ([05]); `rs-matter` is at
  0.5.1 with an unstable API ([06]); Zigbee2MQTT is GPL-3.0 but a separate program reached
  over MQTT ([25]). The swarm puts native ESPHome, Matter and Z-Wave in Phase 1
  ([mind-meld] §7).
- **Recommendation.** Zigbee through Zigbee2MQTT in Phase 0, Z-Wave JS and a Matter
  controller as Phase 1 sidecars, native Rust stacks later behind the same seams. No
  outbound Matter bridge without a certified vendor identity ([06]).

### 4.9 Does an unchanged reading produce an event?

Options are change-only plus a heartbeat, every observation, or adapter-declared ([02]).
[02], [06] and [03] all recommend change-only plus heartbeat; the swarm says "everything
emits" must not mean "everything is retained" ([mind-meld] §8, item 9). Recommendation:
change-only plus heartbeat by default, with an adapter option to emit every observation,
and a decision record saying an unchanged reading is not something that happened.

### 4.10 Is the clock part of the core?

[02] wants a core timer facility, because a scheduler adapter would become a privileged
dependency of every poller; PRIMITIVES.md has a clock adapter; [11] has a scheduler
adapter. Wasm adapters already get a clock from the host ([17]). Recommendation: timers
are a host capability every adapter gets; the schedules flows see are ticks from a clock
adapter; write down that a host timer is runtime, not a privileged built-in.

### 4.11 Smaller calls

- **Federation.** Defer until after Phase 0, as both teams do. Then NATS leaf nodes by
  default, Zenoh as an opt-in adapter ([18], [19]), with a peer's events treated as
  untrusted until paired ([22]).
- **Licence.** [25] and [20] recommend Apache-2.0 for the patent grant and GPLv3
  compatibility. Decide before more code lands, add the licence files, and add
  `license` and `license_class` to the manifest ([25]).
- **Hardware.** [29] estimates a $100 to $165 bill of materials and a $249 to $349 price
  for a two-radio hub, with certification per radio and region; [05] recommends USB
  sticks for v1. Recommendation: no hardware until Phase 0 ships.

### 4.12 What the first Rust workspace already decided

Commit `d2b2c8c` adds `totem-core`, `totem-protocol` and `totem-server`. This is not a
code review; [review], which landed at the same time, covers bugs and raises seven more
founder questions. This table lists design choices the code makes in practice, for the
founders to confirm or reverse.

| Decision | What `d2b2c8c` does | Research position |
| --- | --- | --- |
| Licence (4.11) | Cargo metadata says `MIT OR Apache-2.0`; no licence file | [25]: Apache-2.0 alone |
| Ids (4.1) | UUIDv7 plus a generation counter | Allowed by decision 1; invariant 1's text says ULID |
| Hardware swap (4.1) | Path grants follow a replaced device by default (`follow_new`), per [review] H3 | Decision 1: a new device never inherits old grants |
| Provenance (4.4) | The emitter sets its own origin, per [review] C4 | Invariant 9 and the swarm want it stamped by the bus |
| Schema source (4.6) | Rust types generate OpenAPI 3.1, with a staleness test | Matches [opus] and the swarm; [17] preferred WIT |
| Payloads (4.6) | JSON values described by JSON Schema | Swarm: canonical CBOR; [18]: schema id plus bytes |
| Runtime (4.6) | One in-process async Rust trait with a Tokio shutdown type; no wasm or process host yet | [18]: keep Tokio out of the adapter API |
| Envelope (C1) | Thing id and path, schema, one timestamp, kind, provenance, emitter, idempotency key | Has the id; lacks source time, sequence and quality |
| Requests (C2) | One `deadline_ms`; rejections add `loop_detected` and `rate_limited` | No accepted, queued or progress |
| Reliable routes (C8) | In-memory at-least-once with acks | [18], [30]: refuse without a spool |
| Grant verbs (C6, C7) | Emit, receive, request, spawn, mount; mount checked at both ends | Already treats mounting as granted |
| Ephemeral (C5) | A subscriber class (standard, storage or agent), chosen per route, blocks the last two | Same voice-pipeline gap; [review] C5 wants the class fixed per principal |
| Risk (4.4) | `Critical` safety class on the schema | [22] and the swarm: owner or policy owns risk |
| Flows | A stateless pure-function helper in the core crate, run as an adapter | Close to the swarm's reducer, which also carries state; [13] wants definitions as data |
| Durability (4.2) | A test gate forbids disk I/O in the core | The core holds ids, mounts and grants in memory; where they persist waits on 4.2 |
| Ownership (4.1) | One owned path prefix per manifest | The swarm and C4 separate supervision from addressing |

## 5. Contradictions

### 5.1 Within round one, and with the draft

| # | Topic | One side | Other side | Evidence favours |
| --- | --- | --- | --- | --- |
| 1 | HA bridge | The brief, [opus], [neon]: host integrations | [26], [25], [22]: API mirror first | API first (4.7) |
| 2 | Built-ins | [17], [12], [20]: native behind the contract | [26]: isolate everything | Isolate third-party code; measure built-ins |
| 3 | Rust-only v1 | [20] | [05], [25], [30], [opus]: sidecars from day one | Sidecars; [20]'s own survey finds the mature stacks elsewhere |
| 4 | Matter first | [06]: controller | [20]: bridge; [29]: border router | Controller sidecar (4.8) |
| 5 | Zigbee | [04]: Rust NCP host now | [25]: herdsman sidecar; [opus]: Zigbee2MQTT | Zigbee2MQTT for Phase 0 |
| 6 | Scheduler | [02]: core facility | PRIMITIVES.md: clock adapter; [11]: scheduler adapter | Split (4.10) |
| 7 | Unchanged readings | [02], [06], [03]: change-only | Principle 3 read literally | Change-only, recorded (4.9) |
| 8 | Retention | [26]: 10 days | [11]: 7 days; [27]: three tiers; [28]: 30 days and a year | No consensus (4.2) |
| 9 | Ephemeral and LLMs | Invariant 11 | [28]: `speech.recognized@1` is ephemeral but must reach the agent; [28] also wants 30-day transcripts | Split the flag (C5) |
| 10 | Secrets on the bus | RULES.md rule 4 and invariant 11: PINs ride ephemeral events; [24]: setup codes on a claim | Decision 6: the core never routes a secret; [05], [10] | Secrets off the bus (C5) |
| 11 | Event source | Event row: "source path" | Invariant 1, [27]: key on the id | The id (C1) |
| 12 | Grants and mounts | Grants match path patterns | Invariant 1: grants pin to ids; things have several mounts | Resolve to ids (C6) |
| 13 | Cycles | [12]: reject at load | Invariant 2: stop at run time | Both: per flow at load, system-wide at run time |
| 14 | Presence | Principle 5 | [09]: a geofence event and a 15-minute batch are unequal evidence | Flows see derived presence; envelope carries time and quality |

Housekeeping: RULES.md's list jumps from rule 7 to rule 9, and "No hand-written endpoint
that only one client can use." stands alone where rule 8 should be.

### 5.2 Where the swarm disagrees with PRIMITIVES.md or the topics

| # | Topic | Swarm | PRIMITIVES.md or topics | Evidence favours |
| --- | --- | --- | --- | --- |
| 1 | Time fields | `observed_at` is source time, untrusted, never used for ordering; the bus clock orders ([swarm-arch] §3.1) | [02]: `observed_at` is Totem's time and flows order by occurrence | Swarm for bus order (a forged timestamp can freeze windows); flows may still sort on source time. Fix the names before code |
| 2 | Ownership | Slot binding; supervision separate from addressing ([swarm-arch] §4.2) | Adapter row: "own a subtree of paths"; `d2b2c8c`: one owned prefix | Swarm; fusion is a graph (C4) |
| 3 | Fusion | Slots on one thing, owned by different adapters; "ready to lock" ([mind-meld] §3 C8) | [07], [08]: separate things and a link; [05], [06]: endpoints as child things | Child things for one adapter; slots only after a user-confirmed link (4.1) |
| 4 | HA hosting | Listed as converged and "ready to lock" ([mind-meld] §3 C12), though §4.6 defers it | [26], [25], [22]: never in-process; legal review first | Deferral; C12 should not be locked |
| 5 | Secrets without hardware | `NoSealedSecrets`: radios re-pair after restart ([swarm-sec] §3) | [05]: lost keys mean re-including everything; [10]: exportable key by default | Split by secret type (4.3) |
| 6 | Taint | Session-level taint ([swarm-sec] §6) | Invariant 9: taint inherited along `caused_by` ([21], [22]) | Swarm adds a layer; keep both |
| 7 | Rate limits | Per-thing actuation ledger ([swarm-sec] §5.5) | Invariant 3: per grant | Both |
| 8 | Risk owner | Owner-signed binding; unknown means `security` | [28]: schema annotation; `d2b2c8c`: schema class | Swarm, which matches [22] |
| 9 | Wire | Framed CBOR-RPC | [17]: JSON-RPC over stdio | Measure (4.6) |
| 10 | Cursors | In the `CommitStore` or memory | [02]: core key-value API; [04], [05]: adapter-owned stores | Swarm, with radio keys carved out (4.3) |
| 11 | Retention | A retention class on every event | PRIMITIVES.md: `retained` and `ephemeral` schema flags | Swarm; [11] also suggests an envelope class |
| 12 | Flows | Pure reducer over events | [13]: definitions as data with waits, retries and concurrency modes | Compatible if the engine adapter hosts reducers and owns timers |

## 6. Gaps for a second research round

1. **G1. Bank feeds and finance APIs.** One of the six benchmark apps has no topic.
2. **G2. OpenCode itself.** Principle 11 says "OpenCode-shaped", but no topic file checks
   the patterns against its source; only the proposals did.
3. **G3. Measured performance.** Bus latency at 1,000 and 10,000 events a second, SQLite
   write limits, IPC cost for a busy radio. The swarm notes that nothing in its design
   was compiled or run ([mind-meld] §2).
4. **G4. Path grammar and grant pattern language.** PRIMITIVES.md open question 1, and the
   mapping onto NATS and Zenoh names ([18], [19]).
5. **G5. Ingress and remote access.** Webhooks, OAuth redirects and telemetry push into a
   box behind NAT, and what a relay may see ([02], [08], [10]).
6. **G6. Backup and restore.** Radio keys, coordinator backups, config and history as one
   restorable unit ([04], [05]).
7. **G7. Calendars, email, messaging and weather.** Named in the brief, not studied.
8. **G8. Cameras and media.** Stream handles are designed only in the abstract.
9. **G9. Clients and presentation.** Rendering things without device words ([15], [03]).
10. **G10. Energy.** Solar, batteries and EV charging against the primitives ([27]).
11. **G11. Households.** Several people, guests and children against the grant model.
12. **G12. Legal.** Whether in-process wasm counts as linking for GPL code ([25]) and
    whether a clean-room HAP implementation is safe ([15]).

## 7. Sources

Repository documents: [PRINCIPLES], [RULES], [PRIMITIVES], [NOTES],
[topics/README](topics/README.md), [opus], [neon], [swarm-arch], [swarm-sec], [mind-meld],
[review].

Topic files: [01] HA integration catalogue · [02] push vs pull · [03] HA entity platforms ·
[04] Zigbee · [05] Z-Wave · [06] Matter and Thread · [07] MQTT and ESPHome · [08] cars ·
[09] phones and presence · [10] credentials · [11] Zabbix · [12] telemetry pipelines ·
[13] flow engines · [14] openHAB · [15] hub driver models · [16] ioBroker · [17] Rust
plugin runtimes · [18] event buses and storage · [19] robots, Zenoh and ROS ·
[20] Rust home-automation survey · [21] MCP and agents · [22] security ·
[23] thing description standards · [24] discovery · [25] licensing · [26] HA pain points ·
[27] history and retention · [28] proactive agent · [29] hardware hub ·
[30] connector frameworks.

External sources are listed in each topic file and swarm document. This synthesis opened
none directly.

[PRINCIPLES]: ../PRINCIPLES.md
[RULES]: ../RULES.md
[PRIMITIVES]: PRIMITIVES.md
[NOTES]: NOTES.md
[opus]: opus/architecture.md
[neon]: neon/architecture.md
[swarm-arch]: swarm/architecture.md
[swarm-sec]: swarm/security-model.md
[mind-meld]: swarm/mind-meld.md
[review]: reviews/2026-12-01-d2b2c8c.md
[01]: topics/01-ha-integration-catalog.md
[02]: topics/02-push-pull-dataflow.md
[03]: topics/03-ha-entity-platforms.md
[04]: topics/04-zigbee.md
[05]: topics/05-zwave.md
[06]: topics/06-matter-thread.md
[07]: topics/07-mqtt-esphome.md
[08]: topics/08-cars.md
[09]: topics/09-phones-presence.md
[10]: topics/10-credentials-zero-knowledge.md
[11]: topics/11-zabbix.md
[12]: topics/12-telemetry-pipelines.md
[13]: topics/13-flow-engines.md
[14]: topics/14-openhab.md
[15]: topics/15-hub-driver-models.md
[16]: topics/16-iobroker.md
[17]: topics/17-rust-plugin-runtimes.md
[18]: topics/18-event-bus-storage-rust.md
[19]: topics/19-robotics-zenoh-ros.md
[20]: topics/20-rust-home-automation-survey.md
[21]: topics/21-mcp-and-agents.md
[22]: topics/22-security-capabilities.md
[23]: topics/23-thing-description-standards.md
[24]: topics/24-discovery.md
[25]: topics/25-licensing-clean-room.md
[26]: topics/26-ha-pain-points.md
[27]: topics/27-history-statistics-retention.md
[28]: topics/28-proactive-agent-jarvis.md
[29]: topics/29-hardware-hub.md
[30]: topics/30-connector-frameworks.md

## 8. Round two addendum

Written 2026-12-01, after round two (topics 31 to 42, which answer gaps G1 to G12 in
section 6), the second code review and the swarm's parity roadmap. Sections 1 to 7 are
unchanged. [PRIMITIVES.md](PRIMITIVES.md) revision 2 applies C1 to C5, applies C6 and C8 to
C11 where round two backs them, and takes "flows are principals" from C7 while leaving its
verb names open; every new or changed item there is marked "(rev 2)". Facts come from the
repository files, which carry their own sources; judgement is marked as before.

**[31] Bank feeds (G1).** The bank-feed app passes the six-app test with no special case.
An account is a thing under `/money/<provider>/<connection>/<account>` with a retained
balance, and pending, posted, corrected and removed transactions are four event schemas,
because providers treat pending and posted as separate records. It confirms C1 (booking,
value and provider times differ), C8 (a durable cursor plus an overlap window, not
webhooks, is what makes delivery reliable) and C9, and puts transactions under C5's
`private` label. Merchant text is attacker-chosen, so transactions are
`external_untrusted`. Founder calls: not becoming a licensed account-information
provider (never in the research phase, recommended), which providers ship first (OFX and
SimpleFIN recommended), and keeping payment initiation out of scope.

**[32] OpenCode patterns (G2).** Confirms that principle 11's machinery transfers: one schema
definition generating the API and clients with a CI staleness check, two event surfaces
(a live feed that may drop and says so, and a replay read with a cursor), a bounded queue
per subscriber that fails only that subscriber, and `ask` as a request event with a
deadline that denies when nobody can answer. What does not transfer: OpenCode plugins carry
no capability manifest or sandbox, so invariant 7 has no model there. Its adapter-isolation
question is the one already in 4.6.

**[33] Performance (G3).** The first cost table: hundreds of nanoseconds in-process (a tokio
mpsc handoff at 154 to 884 ns, a wasm component call at 670 ns), about 100 µs for a local
gRPC call, 429 rows/s for one SQLite transaction per row on NVMe, and roughly 11 commits/s
on a Pi SD card on a pessimistic reading, with batching moving both by orders of magnitude.
None of it is a Totem number, and broadcast fan-out is unmeasured. PRIMITIVES gains
invariant 14 (an in-process, indexed, batched hot path). New decisions: a published
event-rate budget (5,000 events/s with p99 under 1 ms on a Pi 5-class board recommended),
and the loss window `reliable` accepts on flash.

**[34] Path grammar and grant language (G4).** Closes most of PRIMITIVES open question 1. One
grammar serves routes and grants: lowercase ASCII segments, `*` for one segment and a
trailing `**` for zero or more, the schema as a separate axis, deny wins, default deny, and
patterns anchored to ids and re-resolved when mounts change. That is the only subset NATS,
Zenoh and MQTT share, with one NATS pairing rule for `**`. It makes C6 concrete and backs
C7's verbs. PRIMITIVES gains invariants 12 and 13 and a proposed decision 7. Still open:
the verb set, ASCII slugs versus UTF-8 segments, and whether a subtree grant covers things
mounted after it was issued, which the topic calls a product call. The wire layout
`totem/<instance>/<schema>/<path…>` needs its own decision record.

**[35] Ingress and remote access (G5).** Closes the reachability need behind the car and
Zapier rows of 2.1. An ingress adapter is the only public listener; each public name maps
to one grant; inbound events are `external_untrusted`; signatures are checked in the
adapter, not the relay; OAuth prefers device flow, then loopback. Tesla telemetry needs a
public mTLS endpoint, which a home box can only offer through a level-4 path or a cloud
collector. PRIMITIVES adds this as a hard case and to invariant 7. Founder calls: whether
Totem ever runs a relay or a hosted OAuth redirect (no for v1 recommended), and whether
end-to-end encryption is required for the API and UI (yes recommended).

**[36] Backup and restore (G6).** Radio and fabric keys cannot be rebuilt from events, so
replay alone is not a backup; the Event row in PRIMITIVES now says so. A snapshot is an
adapter: a barrier event, one sealed section per adapter exported through the request
lifecycle (C2's long-job case), and a manifest keyed by id and generation that refuses
mismatches. It adds weight to 4.2 and 4.3. Founder calls: what restoring grants means
(exact restore with an epoch bump for disaster recovery, re-approval for a move to new
hardware, is recommended) and where the installation key lives.

**[37] Calendars, mail, messaging and weather (G7).** No seventh primitive, and push is a
hint in every case. Two spec changes follow: adapters split trusted structure from
untrusted text into separate schemas so provenance stays precise (PRIMITIVES invariant 9),
and the quality marker gains `predicted` for forecasts (the Event row). It confirms C2 for
sends (acceptance is not delivery) and C5 for one-time codes. Founder calls: no
first-party Signal adapter, phone push through UnifiedPush or ntfy rather than a central
relay, and refusing non-commercial weather endpoints in a commercial deployment.

**[38] Cameras and media (G8).** Refines invariant 10: the event carries a handle id and a
token is minted when a granted principal redeems it, so a stored event is not a live key;
the proxy enforces the token for the whole session; and renderers that cannot authenticate
get a URL bound to one player session. This follows from C5's rule that secrets stay off
the bus. Camera schemas are `private` and detections `derived`. Founder calls: which
cameras Totem claims to support privately, face and plate recognition off unless opted
in, and no HomeKit Secure Video for now.

**[39] Clients and presentation (G9).** Principle 6 can hold in the UI: a client renders any
schema from its kind (C3) and a few standard annotations, an optional `presentation@1`
from the adapter adds hints, and a dashboard is a record, not a primitive. Composite
controls such as a thermostat are bindings over several schemas. Founder calls: an
optional, removable vocabulary pack of domain words, whether code panels exist at all, and
whether a client-side extension must be an adapter.

**[40] Energy (G10).** Confirms C2 from its hardest side: a Modbus write acknowledgement or
an OCPP message result says nothing about the physical outcome, so PRIMITIVES now defines
`completed` as the owner having seen the result. Counters and samples need different
delivery classes and a metric-kind annotation, tariffs are versioned schedules, and a
setpoint needs one writer holding a lease. A local and a cloud adapter on one battery
repeats the fusion question in 4.1. Founder call: who may curtail generation or change an
export limit (human-only by default recommended).

**[41] Households (G11).** Roles are grant bundles the policy adapter compiles, not core
types. Four points are now in PRIMITIVES: grants carry a `not_after` the core checks, so a
cached guest grant fails closed; the recorder filters queries by the caller's grants; a
thing's actuation budget holds across grants; and `human` provenance means an
authenticated person, not a shared tablet. Founder calls: a root group of at least two
adults rather than a single root, an approver set for `ask` (who, how many, no
self-approval), whether a child gets a principal, and a second admin's approval for any
new admin.

**[42] Legal (G12).** No court decision or FSF statement settles process or wasm boundaries
for GPL code. The topic recommends licence and runtime tier as manifest fields, treating
wasm as linking, running every strong-copyleft adapter out of process whether built in or
not (so the privilege follows the licence, not the author, which keeps principle 1), and
Matter rather than a commercial HomeKit bridge. Events a GPL adapter emits are data, not
covered code. Founder calls, with counsel: the core licence (Apache-2.0 recommended, as in
4.11), whether Totem ever distributes copyleft adapters, and whether to offer HAP at all.
The swarm roadmap's HomeKit adapters should stay research-only until then, which its own
licence caveat already says.

**The second code review.** [The review of 31c62d3](reviews/2026-12-01-31c62d3.md) found 13 of
the first review's 19 findings fixed, 6 partly fixed and two new High problems. Four lessons
were gaps in the spec, not only in the code, and are now PRIMITIVES invariants: an event with
no `caused_by` from a tainted session is not clean (finding C4, invariant 9); delegation
carries the parent's constraints, not just its effect (finding H1, invariant 8); one slow
subscriber never fails other emitters (finding N1, invariant 4); and principals are derived
by the supervisor, never self-chosen (finding C2, invariant 8). The fix already made several of the first review's founder
choices in practice (a human approver who is not the requester, combined constraints,
subscriber class fixed per principal, and asking before an exact-path grant follows
replaced hardware). Non-root tokens and the licence are still open, and the shipped binary
currently has no usable credential.

**The swarm's parity roadmap.** [ha-parity-roadmap.md](swarm/ha-parity-roadmap.md), which
landed after section 1 was written, keeps the six primitives, asks to freeze them, and
proposes a Phase 0 of the kernel, a read-only Home Assistant mirror and an MQTT discovery
skeleton, with the public registry closed. It raises three phase-order disagreements with
the swarm architecture for the founders; this addendum does not resolve them.

### 8.1 New founder decisions from round two

In addition to section 4 and the reviews' lists:

1. **Approval and the root.** One root human or a root group of two adults; who may approve
   an `ask`, how many approvals, no self-approval ([41]; both reviews).
2. **Grant scope over time.** Whether a subtree grant covers things mounted after issue, and
   what restoring grants from a backup means ([34], [36]).
3. **Performance and durability targets.** A published event-rate budget and the loss
   window for `reliable` on flash ([33]).
4. **Remote access.** No relay or hosted OAuth redirect in v1; end-to-end encryption for the
   API and UI ([35]).
5. **Licence and copyleft.** Core licence, wasm treated as linking, copyleft out of process,
   whether Totem distributes copyleft adapters, HAP versus Matter, all with counsel ([42]).
6. **Privacy defaults.** Face and plate recognition, which cameras count as private, and
   whether message bodies are recorded by default ([37] recommends opt-in; [38]).
7. **Scope lines.** No account-information licence and no payment initiation ([31]); human-only
   curtailment of generation ([40]); a vocabulary pack and the panel tiers ([39]).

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
