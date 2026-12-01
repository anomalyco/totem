# Totem Mind-Meld — Opus, Neon and Swarm compared against the Principles (final hardened draft)

**Status:** research proposal, 2026-12-01. An appreciative synthesis of three bodies of work — the [Opus proposal](../opus/architecture.md), the [Neon proposal](../neon/architecture.md) and the Swarm synthesis ([architecture.md](./architecture.md) and [security-model.md](./security-model.md), building on [research/PRIMITIVES.md](../PRIMITIVES.md)) — judged against [PRINCIPLES.md](../../PRINCIPLES.md) and [RULES.md](../../RULES.md).

**Method.** Every score, RSS figure and effort estimate is a **judgment or inference** from the cited material, not a measurement. Section references such as "Opus §6.2" point into the proposals themselves. Nothing here is copied from any external project (Principle 12). The purpose is to take the best of all three, not to pick a winner, and to leave the founders and the other agents with **five decisions** to converge on before Phase 0.

**What changed in this pass.** The Swarm drafts were put through an independent cross-family critique and four adversarial red-team passes. That review found real faults in the Swarm's own position, and in several of them **Opus or Neon had been right first**. Section 5 records those plainly: a mind-meld that only catalogued other people's gaps would not deserve the name.

## Contents

1. Why all three adapt so cleanly
2. Principles 1–12 scorecard
3. High-convergence foundation (ready to lock)
4. Deep divergence and trade-off matrix (eight dimensions)
5. What the hardening reviews changed — and where Opus and Neon were right first
6. "Best of" adoption checklist
7. Phase 0 minimal ship list and explicit deferrals
8. Open questions: principle tensions to flag, not drop
9. **Top 5 Mind-Meld Decisions**
10. Sources

---

## 1. Why all three adapt so cleanly

Opus and Neon were written against the original [brief](../BRIEF.md), whose literal framing was a successor platform "where everything is a plugin" with candidate primitives Thing / Capability / Signal / Action / Stream / Relation / Credential / Location. PRINCIPLES.md came afterwards: it **renamed the unit of extension to Adapter**, introduced **Flow**, and promoted a requirement neither the brief nor the proposals made load-bearing — **Principle 8, "the server knows nothing by default."**

That is the only structural reason this comparison is easy. Opus and Neon did not get the vocabulary or Principle 8 *wrong*; they answered a **different, earlier brief**. Their designs are roughly 90% vocabulary-translatable (*judgment*) and materially sound. The real gaps are exactly two, both fixable without redesign:

1. **Storage sits inside the trust path** in both (an event-sourced graph, a last-value cache and a central vault) — a Principle 8 deviation, not a modelling error.
2. **Neither has a first-class Flow** — wiring is a stateful automation engine subscribing to the bus (Opus) or a command/signal dispatcher (Neon). Principle 3 wants wiring to be *pure functions over an immutable Event stream*.

**Appreciation first.** Opus's move to make **extensions themselves Things implementing Interfaces** (§6.2) and Neon's **slotted capabilities with reported/desired twins plus a side-effect class** (§5.1) are the two best single ideas in any of the documents. Both belong in Totem whichever proposal's skeleton is used. The Swarm's contribution is narrower and deeper: an execution model that satisfies Principles 3 and 8 by construction, and the security and trust depth that untrusted third-party Adapters plus AI agents actually break on.

### 1.1 Vocabulary migration (no meaning lost)

| PRINCIPLES.md | Opus | Neon | Translation note |
|---|---|---|---|
| **Adapter** | "plugin" (Tier 0/1/2) | "plugin" (Tier 1/2/3) | Identical intent, including "in-box is an ordinary one". Only the noun changes |
| **Flow** | Automation engine + `automation.rule@1` | `auto-declarative` / `auto-codemode` / `auto-wasm` engines | Present as an *engine* in both; missing as a *pure* concept |
| **Thing** | `Thing` (+ kinds, aliases) | `Node` | Same object; Neon's Node lacks Opus's reported/overlay split |
| **Event** | `Envelope` (durable/ephemeral) + Sample/Occurrence | `Event` (durable/ephemeral) + signal changes | Same; both split durable from ephemeral |
| **Schema** | `Interface` (`name@major`, four member kinds) | `Capability` (URI, slotted) | Same contract idea; version in the name vs in a URI |
| Composition | `part_of` / `via` relations + extension-as-Thing | `Edge(part_of / paired_via)` + per-slot ownership | Neither makes "Adapter owns and starts a child Adapter" structural; the Swarm does |
| Secret | `Secret` + vault handle/lease | `CredentialRef` + vault extension | Identical model |
| Enforcement | PEP + hook chain | Policy engine | The bus **grant check** plus a policy Adapter |

*(Rendered & verified: [`diagrams/07-mind-meld-convergence.svg`](./diagrams/07-mind-meld-convergence.svg))*

```mermaid
flowchart LR
  subgraph OP["Opus proposal"]
    O1["Extensions are Things"]
    O2["Stable id plus aliases and a human path<br/>four member kinds, selectors"]
    O3["Rust types as the schema source<br/>CBOR-RPC named as the safe fallback"]
    O4["Real-core HA worker, passthrough mapping<br/>per-Thing authority"]
    O5["Supervisor generations<br/>typed hook decisions"]
  end
  subgraph NE["Neon proposal"]
    N1["Slotted capabilities<br/>reported and desired twin"]
    N2["Side-effect class<br/>non-overridable owner tier"]
    N3["Kernel ports, durable timers<br/>shadow replay"]
    N4["Unattended fails closed"]
  end
  subgraph SW["Swarm synthesis"]
    S1["Event spine, pure Flows<br/>bus-owned causality, lanes"]
    S2["Stateless core<br/>EventSink and CommitStore Adapters"]
    S3["Process-isolated vault and broker<br/>typed egress firewall"]
    S4["Session-taint agent firewall<br/>registry-run trust pipeline"]
  end
  RV["Cross-family critique and<br/>four red-team passes"]
  MM["Mind-meld target:<br/>Opus and Neon specification depth,<br/>on the Swarm execution model,<br/>hardened by adversarial review"]
  O1 --> MM
  O2 --> MM
  O3 --> MM
  O4 --> MM
  O5 --> MM
  N1 --> MM
  N2 --> MM
  N3 --> MM
  N4 --> MM
  S1 --> MM
  S2 --> MM
  S3 --> MM
  S4 --> MM
  RV -- "confirmed Opus on identity and schema source,<br/>confirmed Neon on durable state" --> MM
  MM --> Q["Top 5 decisions before Phase 0"]
```

---

## 2. Principles 1–12 scorecard

Scale: **3** fully satisfied by design · **2** satisfied in spirit, one deviation · **1** significant gap · **0** contradicts. Scores are a *judgment*, argued in the notes column. The Swarm column is **self-assessed after hardening and should be challenged**; it went *down* on Principle 8 in this pass, for reasons given below.

| # | Principle | Opus | Neon | Swarm | Why (short) | What hardening changed for the Swarm |
|---|---|:-:|:-:|:-:|---|---|
| 1 | Everything is an Adapter; no privileged path | **3** | **3** | **3** | Opus: the pinned set "has no extra privilege", one host handle (§5.2, §7.3). Neon: stage-0 kernel ports chosen by config, one host API (§6.2). Swarm: the core is "only what holds these together" | Holds, with the caveat made structural: anything with ambient OS authority or secret material is pushed out of process, even when it ships in the box |
| 2 | Adapters stack | **3** | **2** | **3** | Opus models nesting with relations and an extension owning N Things (§6.5). Neon expresses nesting with edges and slot ownership (§5.4) but an Adapter cannot own and start a child. Swarm's account → bridge → light is the literal principle | Supervision tree separated from Thing addressing; children declared with digest and grant template; reload policy follows the hardware |
| 3 | The core is an event stream | **2** | **2** | **3** | Opus and Neon are graph-and-dispatch systems that also emit events; the Swarm makes Events the only truth and the graph a projection | Causality and time are now written by the bus, so the stream cannot be forged by an emitter |
| 4 | Any Adapter in, out, or both | **3** | **2** | **3** | Opus's member kinds plus subscribe/invoke are symmetric. Neon's dispatcher is request/response-flavoured | Unchanged |
| 5 | Push or pull must not matter | **3** | **2** | **3** | Opus: explicit poller helper, asleep availability, stale/assumed quality (§6.3, §7.3). Neon: reported/desired twin; polling left implicit | Unchanged; the equivalence test is a Phase 0 exit test |
| 6 | Generalise to Things | **3** | **3** | **3** | Opus's 11-row "one model, no special cases" (§6.8) and Neon's 11-row generality proof (§5.3) are functionally the same proof | Identity now matches Opus: a stable id with mutable addresses |
| 7 | Aggregate → control → anything | **2** | **2** | **3** | All three can aggregate and control; the Swarm names metric aggregation and trigger→action as first-class on one reducer | Unchanged |
| 8 | **The server knows nothing by default** | **1** | **1** | **2** | Opus and Neon make the graph and last-value cache durable by default (Opus §11.1; Neon §6.2 state-store port bound at stage 0) and keep a central vault. Storage *is* an extension in both — but the kernel's correctness depends on it | **Down from a self-assessed 3.** The `realtime` profile is a genuine 3 and is CI-tested. The default `standard` profile ships a second, non-rolling store for Grants and configuration, terminates TLS in a host process, and keeps labels and ledgers in core memory. Each is defensible and each is a flagged stretch |
| 9 | No UI in the core | **3** | **3** | **3** | Opus: the HTTP API is an extension; clients use only `/v1` (§9). Neon: API extensions; built-in UI through the same client host (§8.3) | Approval chrome is host-rendered from typed fields |
| 10 | It drives things for you | **3** | **3** | **2** | Opus's risk × principal matrix, agent-as-principal, propose → simulate → approve and hash-chained audit (§10.2, §12.4) is the most complete. Neon's unattended ask→deny and shadow replay are equally strong (§9.2, §11) | Safer, not richer: session taint and owner-signed risk make agents trustworthy, but the conversational authoring surface is still thinner than Opus's |
| 11 | Rust core, OpenCode-shaped | **3** | **3** | **2** | Opus has the most faithful pattern map (29 patterns, §5.1). Neon maps faithfully with import-boundary CI (§4) | Phase 0 now adopts Opus's Rust-first schema source; the full crate plan still leans on Opus |
| 12 | Never copy code | **3** | **3** | **3** | Opus states it and practises it ("what we deliberately do not copy", §5.2). Neon describes behaviour and cites paths | Clean-room throughout |
| | **Total / 36** | **31** | **27** | **31** | | |

Read the totals carefully. **After honest re-scoring the Swarm ties with Opus; it does not beat it.** The two reach 31 by different routes — Opus through completeness and Principles 10 and 11, the Swarm through Principles 3, 7 and 8 — which is the strongest argument that the right answer is a merge.

| | Spec completeness (*judgment*) | Evidence base | Diagrams / roadmap | Biggest single risk |
|---|---|---|---|---|
| **Opus** | **5/5** — kernel, WIT, manifests, lifecycle, federation, roadmap | Deep, per-claim citations | 10 diagrams, 5 phases | Principle 8 deviation baked into the storage story |
| **Neon** | **4/5** — strong contracts, weaker on federation and edge semantics | Deep, per-claim citations | 7 diagrams, 5 phases | Same deviation plus a shim-maintenance treadmill |
| **Swarm (final)** | **~3.5/5** (*self-assessed*) — envelope, contracts, tiers, budgets, security and pipeline in depth; no federation or client detail of Opus's depth | Eight research tracks, one cross-family critique, four red-team passes; **nothing compiled, nothing executed** | 17 diagrams, 4 phases with a cut list | Unmeasured budgets; a long list of open Principle 8 trade-offs; defences specified but untested |

**Conclusion of the scorecard:** the synthesis should be **"Opus and Neon's specification depth, re-plumbed onto the Swarm's Principle 3/8 execution model, hardened with the reviewed security depth."** Opus is the closer base (Principles 2, 4, 5 and 10 all score 3) and needs one structural change — *storage out of the trust path* — plus Flows.

---

## 3. High-convergence foundation (ready to lock)

Fifteen decisions reached **independently by all three**. Locking them removes most Phase 0 debate.

| # | Decision | Opus anchor | Neon anchor | Swarm anchor |
|---|---|---|---|---|
| C1 | **Rust microkernel; tiny trusted core** (routing, registry, supervisor, one policy point). Core target "under 15k LOC" (Opus, *judgment*) | §1, §2 | §1, §6.2 | PRIMITIVES.md |
| C2 | **In-box == third-party contract.** No second API for built-ins | §5.2, §7.1 | §6.2 | Principle 1; architecture §4.7 |
| C3 | **Three runtime tiers; reject untrusted dynamic libraries** (no stable Rust ABI, no isolation) | §7.5 | §6.3 | architecture §5.1 |
| C4 | **WASM Components (Wasmtime + WIT) are the default for third-party Adapters**: capability-only imports, fuel/epoch limits, millisecond hot reload | §7.5 | §6.3 | architecture §5.3 |
| C5 | **Open, versioned contracts defined outside the core**; no device domains; major in the name, additive minors, lens/translator for majors | §6.4 | §5.1, §6.5 | Schema primitive |
| C6 | **Four temporal member kinds**, and **streams are out-of-band** (the bus never carries video) | §6.1 | §5.1 | "the event carries a handle" |
| C7 | **Typed relations** replacing area/floor/label/"via" registries | §6.5 | §5.1 | Paths + nesting + relation Events |
| C8 | **Multi-provider fusion on canonical identity aliases** (VIN, IEEE address, MAC, legacy entity id) with one owner per slot | §6.3, §14.2 | §5.4, §13.2 | architecture §4.8.4 |
| C9 | **Principals for users, agents, Adapters, Flows and nodes**, with Grants and allow/ask/deny; an unattended mode that never leaves an `ask` hanging | §10.2 | §9.2 | Grant primitive; architecture §6.5 |
| C10 | **Schema-first single API → generated clients, CLI, MCP, Code Mode**; clients never import the core; CI drift check | §9.1 | §8.1 | architecture §6.2–§6.3 |
| C11 | **Durable vs ephemeral event split**, resumable streams with a cursor, bounded per-subscriber queues, a client resync marker | §9.2 | §8.1 | architecture §3.1.4, §6.4 |
| C12 | **HA compatibility = mirror a live hub *and* host unmodified Python integrations in isolated workers**, with a **passthrough** contract so nothing is dropped | §8.1–8.4 | §7.1–7.2 | architecture §7 |
| C13 | **Persistence split into separate Adapters** (log, time series, blob); retention driven by contract metadata | §11.1 | §10 | Sink roles; retention hints |
| C14 | **Flows are run by an Adapter; simulate against real history before activation** in a shadow dispatcher; approval at authoring time | §12.3–12.4 | §11, §13.3 | architecture §3.4.3 |
| C15 | **OCI artifacts + keyless signatures + trust tiers + hub/edge federation with one authority per Thing and HLC ordering** | §7.8, §13 | §6.5, §12 | security-model §7 |

Also converged, and strategic: **Home Assistant's 1 December 2026 freeze is the opening.** New Core integrations stopped; 103 new-integration pull requests closed that day, one after 751 days; Core holds 1,603 manifests; the Marketplace is the only self-serve on-ramp, is explicitly not tested, audited or supported, and has no signatures or checksums ([announcement](https://contributors.home-assistant.io/blog/2026/12/01/new-integrations-go-to-the-marketplace/), [Marketplace PR](https://github.com/home-assistant/core/pull/183502)). All three proposals implicitly answer this: Totem's registry is the missing "self-serve *and* trustworthy" channel.

---

## 4. Deep divergence and trade-off matrix

### 4.1 The eight dimensions at a glance

| # | Dimension | Opus | Neon | Swarm (after hardening) | Synthesis verdict |
|---|---|---|---|---|---|
| D1 | **Core execution model** | Graph of Things/Interfaces/Relations is truth; durable per-aggregate log projects it | Graph + dual bus; command/signal dispatcher is the spine | Event stream is truth; graph is a read model; Flow is a pure, versioned reducer | **Swarm model, Opus expressiveness**: Event is the only truth; Thing state is a rebuildable projection |
| D2 | **Primitive set and identity** | Seven; ULID + aliases + human path | Eight; ULID + display name | Six; `ThingId` + mutable mounts + typed slots; supervision separate from addressing | **Six, with Opus's identity model.** The one Swarm track that made the Path the identity was wrong |
| D3 | **Principle 8: storage and durability** | Storage extension is load-bearing for graph, grants, config | State-store port bound at stage 0 | RAM-only core; two removable contracts (`EventSink`, `CommitStore`); `realtime` and `standard` profiles | **Two contracts, both Adapters, zero-storage profile in CI.** Neon's instinct that durable state needs a real commit was right |
| D4 | **Credential custody** | Central vault extension, leases | Central vault extension, opaque references | Vault and per-family broker as separate processes; use-not-read; brokered by default | **Process-isolated, typed, disclosed.** Both proposals' "handles only" rule, taken to its conclusion |
| D5 | **HA Mode B** | Real headless core per dependency closure | Shim of the public object surface per integration | Not specified independently | **Deferred past Phase 1; real core first, shim later; mirror and MQTT discovery now** |
| D6 | **Tier 2 wire protocol** | wRPC (WIT-native), CBOR-RPC named as fallback | gRPC/Protobuf | One encoding: framed canonical CBOR-RPC over a local socket | **Opus's fallback is the Phase 0 choice**; WIT stays normative |
| D7 | **Schema source of truth and wire encoding** | Rust types with a derive; TOML interface files; CBOR values | OpenAPI + Protobuf + WIT; JSON on the wire | Rust-first now; a language-neutral IDL later; CBOR values | **Opus's approach for Phase 0**, one intermediate representation, generate everything |
| D8 | **Security, safety and ecosystem trust depth** | Risk ladder, pre-approved unattended set, tiers ending in human "Certified" | Side-effect class, unattended ask→deny, automated quality scale | Typed egress, Thing-scoped safety, session-taint firewall, registry-run gates | **Keep both proposals' policy; add the hardened layers in Phases 0–1** |

### 4.2 D1 — Core execution model

| | Opus | Neon | Swarm |
|---|---|---|---|
| Core verbs | report, emit, invoke, subscribe, query, upsert, relate | report signals, publish event, invoke command, upsert node, attach capability | emit, route, grant-check |
| Strength | Most expressive; everything (including extensions) is a Thing; audit and permissions come free | Cleanest separation of state change from action; side-effect class is directly policy-consumable | Best principle fit; trivially replayable, testable and storage-free |
| Weakness | Graph durability is load-bearing → Principle 8 tension; no Flow primitive; poller and command paths can grow special cases | Dispatcher-centric → Principles 3/4 tension; state twin in core → Principle 8 tension; commands privileged relative to events | Under-specified without Opus's member kinds and Neon's side-effect class |

**Reconciliation.** Event is the only truth; Thing state is a *materialised projection* that must be rebuildable by replaying Events — which turns the Opus/Neon graph into a **cache** and restores Principle 8 without losing their modelling. Flow is a pure function `(state, event) -> (state, effects)`; the flow engine is itself an Adapter, so Opus's rule engine and Neon's code-mode engine become *implementations of one Flow contract*. Keep Opus's four member kinds inside the projection (a property is "the last Event of this channel"; an action is "a request Event with a correlated outcome"; a stream is "an Event carrying a handle") and Neon's reported/desired twin as a projection field. **Cost:** one extra indirection on the read path and the need to specify projection determinism — the price of Principle 8, and a cheap one.

### 4.3 D2 — Primitive set and identity

| | Opus (7) | Neon (8) | Swarm / PRIMITIVES.md (6) |
|---|---|---|---|
| Set | Thing, Interface, Member, Relation, Principal, Grant, Secret | Node, slotted Capability, Signal, Command, Stream, Edge, Event, Principal + credential reference | Event, Path, Schema, Adapter, Route, Grant |
| Behaviour contract | Interface with units, risk, retention, ontology | Capability with side-effect class and slot name | Schema ("a Thing is the set of Schemas it speaks") |
| Composition | Relations + extensions are Things | Edge + per-slot owner | **Adapter owns a subtree and starts child Adapters** |
| State / actions | Property (value + time + quality) / Action (may return a Job Thing) | Signal twin + UCUM / Command with idempotency and side-effect class | Event only / request Event + confirmation Event |

Count is not the issue — orthogonality is. The merged set stays at **six**: **Event** (immutable fact with cause and provenance); **Thing** as a *view* — stable id + Paths + aliases + reported/overlay metadata (Opus §6.1 is the best justification written); **Schema** — versioned, slotted, carrying risk (Opus), retention (Opus), side-effect class (Neon) and ontology mapping (Opus); **Adapter** — owns a subtree, starts children, is itself a Thing (Opus §6.2); **Flow** over **Routes**; **Grant**. Deliberately *not* primitives: Secret (an opaque handle resolved by a vault Adapter — both proposals already do this), Principal (a Path with a role; never a second identity system), Location (a Schema plus a relation), Job (a Thing with a job Schema), Signal twin (a projection field).

**The one real disagreement: Path versus stable id.** Path is beautiful for humans and for Adapter-owned subtrees; a rename must not break Flows or Grants. PRIMITIVES.md has already decided: **a ULID-class id is the identity; Path is a mutable mount; Routes and Grants can select on either** (Opus's selector language already does this, §6.9). The acid test before freezing: a one-page model that expresses the 11 generality rows of Opus §6.8 and Neon §5.3 with **no** new primitive.

**Settled by review.** One Swarm research track argued the opposite — that the Path *is* the identity and that the Adapter tree and the Path tree are one tree. The cross-family critique showed it fails on its own example: two Adapters binding slots on one vehicle make a DAG, a bridge's supervision path is not a prefix of its lights' Paths, and a location-encoded "permanent" name breaks or lies the first time a plug moves rooms. Opus's stable id with aliases and a human path (§6.3, §6.9) and Neon's ULID with a display name were both right. The final design is theirs: `ThingId` for identity, Paths as mutable mounts, Neon's named slots as typed sub-addresses, and Grants over explicit scopes ([architecture.md](./architecture.md) §4.2, §4.4).

#### 4.3.1 Six-primitive stress-test reconciliation (`research/PRIMITIVES.md`)

Testing the six primitives in [research/PRIMITIVES.md](../PRIMITIVES.md) (`Event`, `Path`, `Schema`, `Adapter`, `Route`, `Grant`) across all six benchmark applications (smart home, vehicle, bank feed, robot controller, Zabbix-style aggregation, Zapier-style workflows) confirms **six primitives are sufficient — no seventh primitive is required**, and maps every invariant in `PRIMITIVES.md` onto the Swarm's red-team-hardened controls:

| `PRIMITIVES.md` invariant / decision | Failure mode closed | How the hardened Swarm spec implements & sharpens it |
|---|---|---|
| **Inv. 1 / Dec. 1 — Immutable `entity_id` / `ThingId` + generation vs. mutable `Path`** | Slot-reuse confused-deputy: swapping hardware at `/rooms/kitchen/plug` silently inheriting the old device's Grants or history | `ThingId` (ULID/UUIDv7 + generation counter) is the sole identity; `Path` is a mutable mount; hardware swap mints a new `ThingId` unless explicitly migrated; Adapter supervision tree stays separate from Thing mounts ([architecture.md](./architecture.md) §4.2). |
| **Inv. 2 — Bus-owned causality envelope (`trace_id`, `caused_by`, `hop_count`, visited buses)** | Multi-hop software feedback loops without core persistence | Hardened by RT-3-02/03: emitters cannot forge `trace`, `visited`, `hop`, `actor`, or `hlc` — the bus computes all causality fields, adds a bounded `ContinuationChain` depth cap, and fails closed on trace eviction ([architecture.md](./architecture.md) §3.5). |
| **Inv. 3 — Grant rate-limits / cooldowns** | Oscillating Flows or agents wrecking physical relays, compressors, or HVAC | Hardened by RT-3-01: per-Grant rate limits remain for per-principal fairness, **plus** a **Thing-scoped actuation ledger** (`ActuationLedger`) whose budgets never add across two independent Grants, backed by the owning Adapter's durable counter ([security-model.md](./security-model.md) §5.5). |
| **Inv. 4 & 5 / Dec. 2 — Route delivery classes (`latest` vs. `reliable`) + `retained` schemas in bus memory** | High-rate telemetry starving transactional flows; cold-start boot races with no disk persistence | `Latest` (bounded coalesced map) vs. `Reliable` (ordered with idempotency keys + explicit overflow resync), plus five priority lanes with edge-preserving per-source limits on the Safety lane; in-memory `Latest` map closes cold-start races without disk writes ([architecture.md](./architecture.md) §3.1, §3.5.2). |
| **Inv. 6 / Dec. 4 — Request `correlation_id`, `deadline_ms`, bus-emitted `request.rejected`** | Indistinguishable silence between missing owner, denied grant, crash, and slow hardware | Hardened by RT-3-06: `deadline_ms` is **mandatory** on the wire (ceiling ≤ 5 min for `security`/`safety`), paired with a first-class Thing authority epoch so offline queues never flush stale unlocks ([architecture.md](./architecture.md) §3.3.4; [security-model.md](./security-model.md) §5.6). |
| **Inv. 7 & 8 / Dec. 3 — Grants cover off-bus sandbox/egress + `allow`/`deny`/`ask` + monotonic child delegation** | Compromised Adapter port-scanning the LAN or escalating a child's capabilities | Egress firewall (canonicalise-then-classify, RFC 1918 / NAT64 / DNS-rebinding / redirect blocking), statically declared `[[children]]` grant templates with Merkle closure fingerprinting, and fail-closed core PEP + removable policy Adapter ([security-model.md](./security-model.md) §4, §7.3). |
| **Inv. 9 — Event provenance (`human`, `adapter`, `external_untrusted`, `llm_derived`)** | Indirect prompt injection via calendar titles, MQTT payloads, or BLE names actuating physical safety targets | Hardened by XF-2.4 & RT-2.5: bus-clamped Schema `max_trust`, owner-signed `RiskBinding`, monotonic **session-level control-flow taint** (not just argument taint), sticky privacy labels, graph-wide lethal-trifecta checks, and host-rendered approval prompts ([security-model.md](./security-model.md) §6). |
| **Inv. 10 — Out-of-band stream handles bound to `grant_epoch`** | Revoked user/agent continuing to read a live camera or microphone stream | Monotonic `grant_epoch` checked on every request and stream frame (millisecond local revocation) and bound to bus epoch so reboots never resurrect expired tokens ([security-model.md](./security-model.md) §5.6). |
| **Inv. 11 — `ephemeral` schema tag** | PIN codes, auth handshakes, or sensitive location events leaking into storage or LLM context via `/**` | Enforced structurally by the bus: `Ephemeral` Schemas are never delivered to Sink or LLM Adapters regardless of route pattern ([architecture.md](./architecture.md) §3.1.2). |
| **Dec. 6 — Principle 8 credential-broker tension (breaking the exfiltration triangle)** | Untrusted cloud Adapter holding raw refresh tokens while also holding internet egress | Hardened by RT-2.1/2.2/2.3/2.6: `vault.sealed` and per-family `auth.broker` run as separate confined Tier 2 processes (never linked into `totemd`), `secrets.materialize` is deleted in favour of `use-secret`/`bind-transport`, direct-secret Adapters have zero network route, and boards without TPM 2.0 / Secure Enclave use an honest `NoSealedSecrets` profile ([security-model.md](./security-model.md) §3). |

### 4.4 D3 — Principle 8: zero-knowledge core versus event-sourced core

| | Opus | Neon | Swarm |
|---|---|---|---|
| Kernel memory | Graph + last-value cache | Graph + twin state | Path tree, Schema registry, bounded `Latest` map |
| Default persistence | SQLite storage extension for graph, grants, config, log (§11.1) | State-store port bound at stage 0 (§6.2) | **None** in `realtime`; `EventSink` + `CommitStore` Adapters in `standard` |
| Cold boot | Replay graph log from snapshot, mark values stale (§11.2) | Read projections from the state store | Adapters re-announce; a Sink may seed projections |
| Kill the storage → | Core loses grants, config, Flows | Core loses projections and audit | System still runs real-time — Principle 8's stated test |

**The tension, stated rather than smoothed.** Principle 8 says nothing is stored unless a storage Adapter is installed. But Grants and config must survive a restart or every boot re-asks the household — arguably *worse* for privacy than storing them once; Principle 10's audit trail is durable by definition; Neon's resume-a-30-minute-delay-after-reboot and Opus's simulate-over-14-days both need history.

The earlier Swarm answer was "an asynchronous sink that drops under load, plus a read-only Boot Image that runtime changes are committed into". Review showed that this was two things pretending to be one: a lossy sink cannot be a transactional outbox (a crash between dispatch and persistence either actuates twice or loses the off-timer), and "invisible Boot Image commits" would have been a mutable database with worse atomicity, described as if the server wrote nothing. **Neon's kernel ports had the right instinct — durable state needs a real commit — and Opus's resume story assumed it.** What the Swarm adds is that the commit lives in a removable Adapter rather than the kernel.

| Option | What it means | Assessment |
|---|---|---|
| **A — Strict stateless** | Kernel RAM only; nothing durable at all | The `realtime` profile. Cleanest Principle 8; no durable Flows, no audit retention, runtime Grants void at restart. **CI-tested, always available** |
| **B — Two contracts, both Adapters** | `EventSink` (asynchronous, bounded, may drop: history, telemetry, replay) and `CommitStore` (synchronous, atomic, own writer thread: Flow checkpoints, grant epoch, revocations, runtime configuration, audit). The kernel has no storage call. The `standard` profile ships both, named at onboarding, each removable with one command | **Recommended default.** Honest about what is kept. Stretches the principle's "rolling retention" wording for the second store — flagged for a founder ruling |
| **C — Kernel-owned store** (Opus/Neon as written) | The kernel depends on a storage extension or port | Works, and is the simplest to build; it is the Principle 8 deviation this whole comparison turns on |

**Recommendation: B as the default, A always available and tested in CI**, so "the server knows nothing" is a proven property of one profile and an honestly bounded property of the other. This is Decision 2 in §9.

### 4.5 D4 — Credential custody

Opus (`Secret` + vault leases, §10.3) and Neon (credential references + a vault extension, §9.3) both keep credentials out of the kernel and hand Adapters handles — the right instinct, and the Swarm's starting point. Review pushed it further in three directions that neither proposal nor the earlier Swarm draft had reached:

- **Out of the process, not just out of the crate.** A vault compiled into the hub binary shares its address space; a compromised core reads every key. The vault and the credential broker are now separate confined processes.
- **Use, never read.** A lease that returns key bytes to a sandboxed Adapter hands the secret to that Adapter's next version. The vault performs the HMAC, the signature or the authenticated connection; untrusted Adapters never see bytes.
- **The broker is a concentration point, and that is said out loud.** Most consumer cloud APIs do not enforce proof-of-possession, so the broker must hold refresh tokens and make the calls itself. It is isolated per credential family, sealed where hardware allows, typed, and shown to the household on a custody screen ([security-model.md](./security-model.md) §3).

The trade-off is honest: on a board with no hardware root of trust there are no sealed secrets at all, and a live root on the box can read whatever is unsealed. This is Decision 3 in §9.

### 4.6 D5 — HA bridge Mode B: real core versus shim

| | Opus `ha-host` | Neon `bridge-ha-python` |
|---|---|---|
| What runs in the worker | **Real headless hub core** at a pinned version + a small bridge integration (§8.3) | **No hub core**; a Python shim of the public object surface backed by IPC (§7.1) |
| Partitioning | **By dependency closure**: official integrations of one release share a worker; conflicting custom ones get their own | Per integration or compatible cohort, each in an isolated environment |
| Fidelity ceiling | Highest — registries, config-flow framework, translations, loader all real | High on the public surface; fails on private internals, frontend, recorder and HTTP-view access (stated honestly, §7.3) |
| Cost per worker | 100–250 MB RSS in the proposal (*estimate, marked for measurement*); review suggests 250–450 MB | Tens of MB (*inferred*) |
| Maintenance | Track releases; automated smoke test, promote/rollback | Track the public API surface — a shim treadmill, flagged as a top risk (§14) |
| Non-entity surfaces | Config flows, reauth, discovery, BLE via remote scanner, MQTT redirection, OAuth callback proxy | Config/options flows, discovery flows, entity platforms; supervisor and custom cards excluded |
| Failure mode | The hub's own bugs, isolated to one worker | Shim gaps → load-time errors; a class of integration silently unsupported |

**Verdict.** Opus's real-core worker is the correct default and the more defensible bet: it cannot drift from the API because it *is* the API, and dependency-closure partitioning is an elegant fix for the shared-environment conflict problem ([dependency FAQ](https://www.home-assistant.io/faq/problems-with-dependencies), [issue 171055](https://github.com/home-assistant/core/issues/171055)). Neon's shim is the better *second* implementation — a light-worker profile for the most-installed pure integrations on Pi-class boards. Two corrections from review: the per-worker cost is more likely **250–450 MB** than the 100–250 MB all three documents assumed (*reviewer estimate; nobody has measured it*), which rules hosted workers out on 2 GB boards; and for a two-person team **neither worker type belongs in Phases 0–1**. The day-one migration is Opus's and Neon's shared first route — mirror the live hub (`adapter-ha-link`) and consume MQTT discovery — with native protocol Adapters next ([ESPHome native API](https://developers.esphome.io/architecture/api/protocol_details), the [Matter server](https://github.com/matter-js/matterjs-server), [zwave-js-server](https://github.com/zwave-js/zwave-js-server)). **Contract to lock now:** one bridge Schema, one mapping table, and Opus's legacy passthrough Schema so nothing is ever dropped (§8.4).

### 4.7 D6 — Tier 2 wire protocol

| | Opus: **wRPC** | Neon: **gRPC/Protobuf** | Swarm: **framed CBOR-RPC** |
|---|---|---|---|
| Schema source | The same WIT world as Tier 1 | `.proto` alongside OpenAPI + WIT | The Schema catalog, CBOR-encoded |
| Codegen | Bindgen + peer libraries | Richest ecosystem | Small hand-written peer per language |
| Streaming | Native component-model streams | First-class bidirectional | Manual chunk framing + out-of-band handles |
| Browser | Weak | gRPC-Web only | Good (frames over WebSocket) |
| Maturity risk | **High** — [wRPC](https://github.com/bytecodealliance/wrpc) is young; Opus names a CBOR-RPC fallback (§15.2) | Low–medium; heavier dependencies | Low technical risk; higher "we build it ourselves" cost |
| Size / latency | Unknown at scale (*inferred*) | Compact; framing overhead (Neon: 50–200 µs over a local socket) | Smallest headers; must be benchmarked |

**Verdict.** Do not bet the architecture on wRPC's maturity, and do not inherit a second schema source from Protobuf. **Normative = the WIT world; the only Phase 0–1 encoding = framed canonical CBOR-RPC**, which is exactly the fallback Opus named for itself (§15.2). wRPC and a gRPC Adapter remain later options behind one conformance suite. One Swarm track preferred wRPC as primary; the cross-family critique's point — that a two-person team cannot keep three encodings semantically identical — settles it.

### 4.8 D7 — Schema source of truth and wire encoding

| | Opus | Neon | Swarm |
|---|---|---|---|
| Source of truth | Rust types with a schema derive | OpenAPI 3.1 + Protobuf + WIT | A small IDL compiled to an IR; typed WIT for the guest ABI |
| Encoding | Canonical CBOR for dynamic values; JSON at the HTTP edge | JSON on the wire; Protobuf for Tier 2 | CBOR for values; JSON Schema derived for forms |
| Good | One source, no drift; dynamic contracts survive without recompiling | Familiar artifacts and tooling | Non-Rust authors are not second-class |
| Bad | **The Rust crate becomes the de facto spec**; a bespoke TOML dialect (Opus names this, §15.3) | **Three artifacts to keep in sync**; JSON strings in WIT lose static typing at the boundary | A compiler/generator investment before anything runs |

**Verdict.** One **canonical intermediate representation**, and **generate everything** with a CI drift check (both Opus §5.1 and Neon §4 already require one). For Phase 0 the source is **Opus's: Rust types with a derive**, producing OpenAPI, clients, the MCP catalog and the CLI. The Swarm's language-neutral IDL stays the longer-term proposal, so that the Rust crate does not become the de facto spec (the risk Opus itself names, §15.3) — but building a compiler for a dozen targets before one device is controlled was the Swarm's over-reach, not Opus's.

### 4.9 D8 — Security, safety and ecosystem trust depth

Neither Opus nor Neon is weak on security — both have layered policy, unattended modes, sandboxes, scoped secrets and hash-chained audit. The Swarm adds the four things that *untrusted third-party Adapters plus AI agents* actually break on.

| Swarm addition | What Opus/Neon have today | The gap it closes | Shape |
|---|---|---|---|
| **1. Egress firewall** (private ranges, link-local, SSRF, DNS rebinding) | Host allow-lists on an HTTP service (Opus §10.3) / an egress allowlist (Neon §6.5) | An allow-list by *hostname* does not stop the name resolving to loopback, a metadata address or a private range, or re-resolving later; redirects and Adapter-to-Adapter pivots are unchecked | A deny-by-default egress chokepoint: resolve once, canonicalise, classify every address, pin the IP, re-validate redirects ([RFC 1918](https://www.rfc-editor.org/rfc/rfc1918), [RFC 3927](https://www.rfc-editor.org/rfc/rfc3927), [OWASP SSRF](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)) |
| **2. Physical-safety invariants** | Risk classes including `safety`, "with interlocks" (Opus §10.2, §14.2) / a physical side-effect class (Neon) | Both treat safety as a **policy default**. Policy can be re-granted; physics cannot | Safety envelopes as typed Schema metadata enforced through the *generic* grant-condition path; interlocks in the owning Adapter; fail closed on bad quality; a non-overridable owner ceiling |
| **3. Prompt-injection firewall** | Risk classes, asks, propose → approve (Opus) / plus dry run (Neon) | Risk classes gate *what*, not *why*: untrusted text entering a model's context can steer tool calls | Provenance-typed Events; untrusted text can never fill a privileged action's arguments; a tool-less summariser; a static exfiltration check ([OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)) |
| **4. Review-free trust pipeline** | OCI + keyless signing + tiers + conformance (Opus §7.8) / OCI + signatures + automated quality scale (Neon §6.5) | Both still imply *humans* at the top tier; neither defines what happens to a **bad version of a good Adapter** after install, or how revocation propagates | Six automated gates on every version, capability-diff re-approval by the *user*, version-ranged signed revocation ([Sigstore](https://docs.sigstore.dev/), [SLSA](https://slsa.dev/), [Obsidian](https://obsidian.md/blog/future-of-plugins/), [store review](https://developer.chrome.com/docs/webstore/review-process), [extension runtime security](https://code.visualstudio.com/docs/configure/extensions/extension-runtime-security)) |

Review then went through all four additions and broke each in at least one place; the repaired versions are in [security-model.md](./security-model.md), with every finding indexed in its §8 matrix. Two policy divergences between Opus and Neon still resolve by keeping *both* halves. **Unattended:** Opus runs Flows with a grant set approved at authoring time; Neon settles `ask → deny`. Use both — **Flows get pre-approved sets, agents fail closed** — inside one algebra where Neon's non-overridable owner tier is a monotone ceiling. **Risk ordering:** Opus's ladder and the Swarm's label *set* use the same labels and defaults; only the comparison changes ("financial" and "safety" are incomparable, so a ranking eventually lets a transfer unlock a door).

**Strategic point.** The freeze makes this the product, not a checkbox. Totem wins the long tail **only** if an Adapter can be published without a human reviewer *and* be safer than a marketplace integration. For two people that means the deterministic part of the pipeline first and no public registry until it exists ([architecture.md](./architecture.md) §7.3).

---

## 5. What the hardening reviews changed — and where Opus and Neon were right first

The Swarm drafts were reviewed adversarially: one independent critique from a different model family, and four red-team passes on sandboxing and supply chain, credentials, physical safety and the review pipeline. Nothing was executed; these are careful hostile readings. The table records the corrections that matter for convergence, and gives credit where the answer was already in one of the two proposals.

| # | What the earlier Swarm draft said | What review found | What the final draft says | Who had it right first |
|---|---|---|---|---|
| 1 | "The Adapter tree is the Path tree"; one track made the Path the identity | Fusion is a DAG; prefix attenuation fails on the first example; location-encoded ids rot | `ThingId` identity; mutable mounts; typed slots; supervision separate from addressing; Grants over explicit scopes | **Opus** (stable id + aliases + human path, §6.3) and **Neon** (ULID + display name; named slots, §5.1) |
| 2 | One lossy asynchronous sink for everything, plus "config commits" into the Boot Image | A drop-oldest sink cannot be a transactional outbox; runtime mutation of the Boot Image is a database in disguise | `EventSink` and `CommitStore` as two removable contracts; an explicit `config.store`; two honest profiles | **Neon** (kernel ports and durable execution state, §6.2, §11) saw that durable state needs a real commit |
| 3 | A language-neutral IDL compiler in Phase 0; wRPC possibly primary; three wire encodings | A thirty-engineer plan for two people | Rust-first schema; one Tier 2 encoding; an explicit cut list | **Opus** (Rust types as the source, §9.1; CBOR-RPC as fallback, §15.2) |
| 4 | Vault and broker as in-box Adapters inside the hub binary; a function returning key bytes; a guest-held TLS tunnel as one default and a broker as another | A compromised core reads everything; the exfiltration rule was a lint; custody was undefined | Separate confined processes; use-not-read; one default (brokered); a named, consented capability for tunnels; a `NoSealedSecrets` profile | Both proposals' **handles-only** instinct (Opus §10.3, Neon §9.3), taken to its conclusion |
| 5 | Risk "resolved from the target Schema"; trust "stamped by the origin" | The Schema and the origin belong to the untrusted publisher | Owner-signed risk bindings; trust clamped by the bus; lanes from a signed table | **Neon**'s non-overridable owner tier (§9.2) is the natural home for the binding; **Opus**'s contract metadata (§6.4) is what gets bound |
| 6 | Loop counters and rate limits kept per Flow and per Grant; safety Events exempt from all damping | Two compliant Flows chatter one relay unseen; one failing sensor starves a real alarm; a noisy sensor disables security automations | Thing-scoped actuation ledger; per-source safety-lane limits; degrade instead of disable; interlock as a declared Adapter capability; safe state at boot | **Opus** ("with interlocks", §10.2) and **Neon** (physical side-effect class, §5.1) both pointed at the owning extension |
| 7 | Taint computed from the arguments of a tool call; a per-Flow exfiltration check; an agent-supplied reason in approval prompts | Clean constant arguments carry an injected intent; two Flows split the trifecta; the prompt itself is phishable | Session-level taint; sticky labels and a graph-wide check; host-rendered approvals | **Opus**'s propose → simulate → approve (§12.4) and **Neon**'s unattended fail-closed (§9.2) are the frame these sit in |
| 8 | Emitters wrote their own `trace`, `visited`, `hop` and timestamps | A forged visited set suppresses another Flow; a future timestamp freezes every window | Causality and time are bus-owned | **Opus**'s `Cause` and **Neon**'s per-aggregate sequence were kernel-assigned to begin with |
| 9 | Publisher-run rebuild and model audit accepted in lean tiers; revocation by a single operator with a delayed countersignature; discovery for untested Adapters | Audits of decoy source; self-graded verdicts; one laptop disabling ten thousand homes; a spoofed advertisement behind a branded prompt | Registry-run rebuild and bound audit; the model is advisory; signed artifact identity; lineage continuity; quorum kill switch with `notify` default for safety Things | **Opus** (re-approval when Grants widen, §7.8) and **Neon** (quality scale computed by registry CI, §6.5) both placed checks on the registry side |
| 10 | Budgets that fit a 500-device home in about 1.3 GB including a hosted Python worker; 8 MiB per feed subscriber | Feed buffers and real worker sizes were uncounted; a Pi 4 has no battery-backed clock | Global feed caps; hosted workers unsupported on 2 GB; an `Unsynced` clock state that fails closed | **Opus** flagged its own worker figure "for measurement" (§8.3) — the right caveat |

The pattern is worth naming. Where the Swarm stayed close to what Opus and Neon had independently agreed, it held up. Where one research track ran ahead on elegance — one tree, one sink, one compiler — review pulled it back to something much closer to the two proposals.

---

## 6. "Best of" adoption checklist

### 6.1 Adopt from Opus (highest-confidence, lowest-cost wins)

- [ ] **Adapters are Things; services are Schemas** (§6.2) — one linking mechanism, uniform permissions and audit; querying for Adapters works like querying for lights.
- [ ] **Four member kinds as the temporal vocabulary** — property, event, action, stream — and the explicit rejection of Job and Location as primitives (§6.1), used as Thing *projection* shapes.
- [ ] **Contract metadata as policy inputs**: risk, retention, coalesce, idempotent, wakes-device, unit, range, plus ontology mappings to Matter clusters and legacy domains (§6.4).
- [ ] **Selector language** for Grants, subscriptions, queries and Flow inputs, so Grants are patterns rather than id lists (§6.9).
- [ ] **Hook chain with typed decisions** (continue-with-patch, deny, respond, merge, drop) instead of in-place mutation, with per-hook Grants (§7.2, §5.2).
- [ ] **Supervisor semantics**: content-hash generations, last-good fallback, failure isolation with error references, dependency DAG, waiting on a missing provider (§7.6).
- [ ] **Poller and quality vocabulary**: quality ∈ {good, stale, assumed, estimated, substituted}, an "asleep" availability, source time vs observed time (§6.3).
- [ ] **The mapping table plus legacy passthrough** so no mirrored entity is ever dropped (§8.4) — the single most important bridge detail.
- [ ] **Real-core HA worker with dependency-closure partitioning**, OAuth-callback proxy, remote BLE scanner and MQTT redirection (§8.3).
- [ ] **Define schema-first, then generate** OpenAPI, AsyncAPI, the MCP catalog, the CLI, WIT and SDKs, with a CI drift check (§9.1).
- [ ] **Risk × principal defaults matrix** and **unattended = grant set approved at authoring** for Flows (§10.2).
- [ ] **Hash-chained audit with the full cause chain**, and "what did the agent do?" as a filtered audit query (§10.4).
- [ ] **Per-Thing authority** for migration, so no Flow writes to a Thing the old hub still owns (§6.3).
- [ ] **Stable id + aliases + human path as the identity model** (§6.3, §6.9) — confirmed by review as the right answer to the Path-versus-id question.
- [ ] **Rust types with a derive as the Phase 0 schema source**, and **CBOR-RPC as the first Tier 2 encoding** (§9.1, §15.2).

### 6.2 Adopt from Neon (things Opus lacks or does less well)

- [ ] **Slotted capabilities** — name the slot (`hotend`, `bed`, `chamber`, `cloud`, `obd`) so multi-provider fusion is typed, not a string convention (§5.1, §5.4). The cleanest fix for the 3D-printer and car cases.
- [ ] **Reported/desired twin + UCUM units** (§5.1) — the one modelling idea both other designs under-serve.
- [ ] **Side-effect class on every command**, consumed *directly* by policy (read, mutate-local, mutate-physical, security-sensitive, financial, external-network) (§5.1).
- [ ] **Kernel ports as a concept** (state, time series, blob, auth, audit sink; §6.2) — the cleanest articulation of "storage is an Adapter" and the scaffolding for the Principle 8 fix: remove them from the kernel and make them grant-checked Adapter bindings.
- [ ] **Mandatory connected/resync marker + resume cursor + a bounded 4,096-entry queue** (§8.1) — copy the *behaviour*, implement fresh.
- [ ] **Unattended = `ask → deny`, fail closed** for agents (§9.2).
- [ ] **Non-overridable owner/safety tier loaded first** (§9.2).
- [ ] **Durable execution for declarative Flows** — resume a 30-minute delay after reboot (§11); the strongest argument *for* a Sink Adapter, declared in the Flow's contract.
- [ ] **Shadow dispatcher for replay** ("would have fired 6 times, saved $4.20") as the universal simulation primitive (§11).
- [ ] **`search(query)` progressive catalog with a token budget** (about 2,000 tokens inline) and concurrent settle-all calls (§8.2) — critical for a home with hundreds of Things.
- [ ] **JSON by default when output is not a terminal**, one structured object per command, and a raw operation escape hatch in the CLI (§8.2).
- [ ] **Namespace-prefixing of every client command, route and slot** with the Adapter id (§8.3).

### 6.3 Adopt from the Swarm (the differentiators, as hardened)

- [ ] **Flow as a pure, versioned reducer over an immutable Event stream**, with Effects as data, derived idempotency keys, ordered collections and canonical state.
- [ ] **The envelope**: `(epoch, seq)` cursor, bus-stamped time, retention classes (`Ephemeral`, `Latest`, `Log`), a cause chain written only by the bus, trust clamped at ingress.
- [ ] **Causality enforced at the bus**: visited set, hop ceiling, continuation depth and per-trace fingerprints for software loops; a **Thing-scoped actuation ledger**, per-Thing settle windows and a zone damper for physical ones; five priority lanes with per-source limits on the Safety lane.
- [ ] **Two namespaces** — supervision and addressing — with monotone attenuation over explicit scopes and statically declared children.
- [ ] **Stateless RAM core + `EventSink` and `CommitStore` Adapters + a read-only Boot Image + a CI-tested zero-storage profile** — Principle 8 as a build target, with the default profile's stretches written down.
- [ ] **Process-isolated credentials**: a use-not-read vault and a per-family broker making typed, instance-bound calls; no token or key bytes in any untrusted Adapter.
- [ ] **Typed egress** as the only socket door: exact hosts, opaque handles, canonicalise-then-classify, connect to the validated address, no redirects, version-bound destinations and a taint budget.
- [ ] **Physical safety in the owning Adapter**: declared interlocks, mandatory deadlines, authority epochs, safe state at boot, per-Schema fail mode, kill switch as a wire.
- [ ] **The deterministic injection firewall**: session taint, owner-signed risk bindings, sticky labels, a graph-wide exfiltration check, host-rendered approvals.
- [ ] **A review-free trust pipeline that the registry runs**: clean rebuild, closure diff, static scan, behavioural run with an egress trace, an advisory audit, signed artifact identity, lineage continuity and capability-scoped, quorum-gated revocation.
- [ ] **Policy algebra with four combinators** (`Rules`, `Override`, `Restrict`, `Fallback`), strict unattended settlement and a millisecond `grant_epoch` revocation.
- [ ] **Encode-once event feed** with per-subscriber and global memory caps, a terminal overflow frame, a typed gap frame instead of pretended replay, and coalesced delivery for dashboards.
- [ ] **Hardware budgets as platform profiles** that the installer enforces, with CI regression benchmarks — all figures still to be measured.

---

## 7. Phase 0 minimal ship list and explicit deferrals

The cross-family critique's most useful finding was not a vulnerability: the combined research described a platform for thirty engineers. This list is the proposed lock for a two-person team (detail and exit tests in [architecture.md](./architecture.md) §7.3).

**Phase 0 (months 0–3): one proving vertical slice.**

- Rust microkernel, Cargo crate DAG and CI lints.
- Rust-first schema codegen: OpenAPI, Rust and TypeScript clients, MCP catalog, CLI.
- Tier 1 on WASI 0.2 only; Tier 2 over framed CBOR-RPC on a local socket only.
- SQLite `EventSink` and `CommitStore`, and the zero-storage `realtime` profile in CI.
- `net.egress` with the full canonicalisation corpus; the enforcement point with the owner safety ceiling, owner-signed risk bindings, session-level taint and host-rendered approvals.
- Bus-owned causality, lanes with per-source limits, the Thing actuation ledger, `grant_epoch`.
- `adapter-mqtt-ha-discovery` and `adapter-ha-link`.
- A pure Flow reducer SDK with `totem flow simulate --since 14d`.
- Local manifest verification, signatures, Gate 2 and Gate 3. **No public registry.**

**Formally deferred to Phase 2 or later:** the bespoke IDL compiler; WASI 0.3 streams; wRPC and gRPC sidecar profiles; `adapter-ha-host` and any Python shim; the multi-vendor model audit panel; the dual-model summariser; the full server-driven UI layout engine and third-party panels; multi-hub federation; `AdoptChildren` beyond stateless parents; gVisor and microVM isolation; hardware key ceremonies and a Certified lab.

**Phase 1 (months 3–6)** carries the process-isolated vault and broker, the serial and BLE brokers, the registry-run rebuild, the behavioural gate with egress traces, signed artifact identity and revocation, native ESPHome/Matter/Z-Wave Adapters and the combinator library.

---

## 8. Open questions: principle tensions to flag, not drop

1. **Principle 8 versus the default profile.** The principle authorises "a storage adapter … with a rolling retention period". The `standard` profile also ships a `CommitStore` for Grants, runtime configuration and security state that is *not* rolling. Is a second, clearly named, removable store within the principle? Needs a founder ruling (Decision 2).
2. **Principle 8 versus Principle 10 (audit).** A zero-storage system can produce signed, exportable audit Events but cannot guarantee retention. *Proposal:* audit is a committed Event stream; retention is an explicit store choice; `realtime` shows "audit retention: none" permanently.
3. **Principle 8 versus durable Flows and safety.** Resume-after-reboot requires storage; a Flow that owns a safety timer must be durable or must rely on an Adapter-enforced deadline. *Proposal:* a Flow that needs durability declares it and refuses to activate without a store; safety limits live in the owning Adapter so the hub can stay stateless.
4. **Principle 8 versus "Adapters hold the secure connections".** For sandboxed Adapters the egress and broker processes hold the TLS connection, not the vendor Adapter the user installed. The core still sees nothing; whether the principle's wording is honoured is a founder call (Decision 3).
5. **Principle 8 versus credential brokering.** The broker keeps the core ignorant and protects against a malicious Adapter update, but it concentrates a household's cloud grants per credential family. The letter is honoured; the spirit is arguable.
6. **Principle 8 versus labels and ledgers.** Clamped trust, bound risk, lanes, taint counters, the Thing actuation ledger, the grant epoch and the clock state are all knowledge the core holds in RAM. They are the minimum needed to route and to refuse — and they are more than "nothing".
7. **Principle 1 versus a kernel that checks Grants.** Enforcement must be in the trusted core (a bypassable policy Adapter is not a boundary); *decisions* can be an Adapter. PRIMITIVES.md has already decided this split; PRINCIPLES.md should say plainly that it is the one thing the kernel enforces.
8. **Principle 1 versus out-of-process in-box Adapters.** The vault, broker and transport brokers ship in the box but must run as separate processes. They use the same public contract, so the principle holds — but "in the box" no longer means "in the binary".
9. **Principle 3 ("everything emits") versus Principle 8 and physics.** A 10 Hz meter × 200 Things is a firehose. Events are always emitted on the bus; coalescing and retention are Schema hints honoured by projections and stores. "Everything emits" must not mean "everything is retained", and on the Safety lane it must not mean "everything is exempt from rate limits".
10. **Principle 6 versus Schema sprawl and curated tables.** Removing domains moves the interoperability burden to the Schema catalog, and review added a curated risk and lane table on top. Five incompatible "light" variants is the failure mode Opus (§15.1) and Neon (§14.1) both name. Who curates, and how is the curated table kept from becoming a relationship gate?
11. **Principle 9 versus client extensibility.** "No UI in the core" is satisfied; "clients can be extended" needs a stable client-extension contract with its own sandbox and grant model. Deferred, not solved.
12. **Principle 10 versus session taint.** An agent that has read an email cannot unlock a door in the same session. That is the safe default and it makes a Jarvis-like assistant feel more constrained. How strict should it be?
13. **Principle 12 versus reading other projects.** Reading public, permissively licensed code is permitted; copying is not. Every reference stays at the level of *pattern + path* with our own Rust implementation.
14. **Open publishing versus rate caps and identity gating.** Admission control was added to protect a two-person escalation budget. Is "open publishing" still the honest description?

The full lists are in [architecture.md](./architecture.md) §8 and [security-model.md](./security-model.md) §9.

---

## 9. Top 5 Mind-Meld Decisions

Five decisions, each with a recommended default, the options, what each proposal contributes, and the evidence that should settle it. They are ordered by dependency: each unblocks the next.

*(Rendered & verified: [`diagrams/17-top5-decision-dependencies.svg`](./diagrams/17-top5-decision-dependencies.svg))*

```mermaid
flowchart TD
  D1["Decision 1: identity and addressing<br/>ThingId, mutable mounts, typed slots,<br/>supervision separate from addressing"]
  D2["Decision 2: the Principle 8 durability contract<br/>EventSink and CommitStore Adapters,<br/>realtime and standard profiles"]
  D3["Decision 3: credential custody and egress<br/>process-isolated vault and broker,<br/>brokered by default, hardware-root wording"]
  D4["Decision 4: who owns risk, safety and agent authority<br/>owner-signed bindings, Thing-scoped budgets,<br/>interlock capability, session taint"]
  D5["Decision 5: the trust pipeline and the Phase 0 cut<br/>registry-run gates, advisory model audit,<br/>one encoding, Rust-first schema, deferral list"]
  P0["Phase 0 design lock"]
  D1 --> D2
  D1 --> D4
  D2 --> D3
  D2 --> D4
  D3 --> D5
  D4 --> D5
  D5 --> P0
```

### Decision 1 — Identity and addressing

**Decide:** a Thing's identity is an immutable `ThingId`; Paths are mutable mounts; a slot is a typed `(ThingId, slot)` sub-address; the Adapter supervision tree is a separate namespace from Thing mounts; Grants attenuate over explicit `(Things or mount subtree) × Schemas` scopes.

| | |
|---|---|
| Options | (a) stable id + mutable Paths (Opus, Neon, PRIMITIVES.md); (b) the Path is the identity and the Adapter tree is the Path tree (one Swarm track); (c) hybrid with tombstone aliases |
| **Recommend** | **(a).** It is already PRIMITIVES.md invariant 1, both proposals reached it independently, and review showed (b) fails structurally |
| From Opus | Aliases, the human path and the selector language (§6.3, §6.9) |
| From Neon | Named slots for multi-provider fusion (§5.1, §5.4) |
| Still open | How a `ThingId` survives a restart with no storage (derive from identity claims and pins); whether a `Subtree` Grant follows a Thing that moves out of it |
| Settle with | A one-page model expressing the 11 generality rows of Opus §6.8 and Neon §5.3 with no new primitive, plus a test: move a plug between rooms and show every Flow, Grant, overlay and history query unchanged |

### Decision 2 — The Principle 8 durability contract

**Decide:** the kernel never touches disk; durability is two removable Adapter contracts — a lossy asynchronous `EventSink` and a synchronous atomic `CommitStore`; there are two named install profiles, `realtime` (zero storage, CI-tested) and `standard` (both stores, shown at onboarding); the Boot Image is read-only and runtime changes go to a visible `config.store`.

| | |
|---|---|
| Options | (a) strict stateless only; (b) two contracts as Adapters with both profiles; (c) a kernel-bound storage port (Opus/Neon as written) |
| **Recommend** | **(b)**, with (a) as an always-supported profile |
| From Opus | Event-sourced resume and retention driven by contract metadata (§11) |
| From Neon | The insight that durable execution needs a real commit, and kernel ports as the cleanest statement of "storage is replaceable" (§6.2, §11) |
| Needs a founder ruling | Whether a non-rolling store for Grants and configuration is within Principle 8's last sentence; a written definition of "stored" (bytes on durable media, including logs and core dumps); whether a read-only Boot Image and bounded in-memory state count as "knowing" |
| Settle with | The zero-storage CI job passing conformance; a crash-injection test showing no double actuation and no lost timer between commit and dispatch; a measured fsync budget on a microSD card |

### Decision 3 — Credential custody and egress

**Decide:** the vault and the credential broker are separate confined processes, never linked into the hub binary; untrusted Adapters use secrets without reading them and make typed, instance-bound brokered calls; host-brokered egress is the single default and a guest-held connection is an explicit, consented capability; boards without a hardware root run a `NoSealedSecrets` profile with honest wording.

| | |
|---|---|
| Options | (a) central in-process vault with leases (Opus/Neon as written); (b) process-isolated vault + per-family broker, brokered by default; (c) guest-held TLS tunnels by default; (d) no cloud credentials |
| **Recommend** | **(b)**; (c) only as a named capability; (d) documented for owners who reject concentration |
| From Opus | Vault-issued leases and host allow-lists (§10.3) |
| From Neon | Opaque credential references and a secret port (§9.3) |
| Needs a founder ruling | Is a hardware root of trust a product requirement? Does a host process holding the TLS connection satisfy "Adapters hold the secure connections"? Is per-family broker concentration acceptable, and what does the custody screen say? |
| Settle with | A core dump of the hub containing no secret; the hostile egress corpus failing closed against both egress processes; a cross-instance brokered call returning one opaque denial; a restart on a board without a TPM re-pairing instead of unlocking from a stored key |

### Decision 4 — Who owns risk, safety and agent authority

**Decide:** risk, lane and trust are never publisher- or emitter-authoritative — risk comes from an owner-signed binding with a standard-trait floor, and unknown means `security`; actuation budgets are kept per Thing and never add across Grants; an Adapter that owns a `safety` action declares and enforces its own interlock and boots to a safe state; an agent session that has ingested untrusted content cannot take a privileged action without fresh, host-rendered owner confirmation.

| | |
|---|---|
| Options | (a) policy rules over self-declared metadata (Opus/Neon and the earlier Swarm draft); (b) a kernel-resident safety module; (c) owner-signed bindings + generic grant conditions keyed to the Thing + interlocks in the owning Adapter + session taint |
| **Recommend** | **(c).** (b) violates Principle 1; (a) is defeated by a mislabelled Schema or a clean-argument injection |
| From Opus | The risk × principal matrix, pre-approved grant sets for Flows, propose → simulate → approve (§10.2, §12.4) |
| From Neon | The non-overridable owner tier, the side-effect class, unattended `ask → deny` (§5.1, §9.2) |
| Still open | Who curates the standard-trait risk table; how strict session taint should be for `security` actions; frost protection versus an owner deny; whether a software gate can ever *verify* an interlock |
| Settle with | A red-team suite that must all fail closed — two-principal heater cycling, a `comfort`-labelled unlock, an unlock with constant arguments after reading an invite, a two-Flow exfiltration path, a stale queued unlock, a 50 Hz safety-sensor chatter — plus a proof that enforcement is the same code path as any other grant condition |

### Decision 5 — The trust pipeline and the Phase 0 cut

**Decide:** the registry runs every gate it trusts (clean rebuild, closure diff, static scan, behavioural run with an egress trace); the model audit is registry-run, bound to the exact commit and diff, and **advisory**; artifact identity and revocation are threshold-signed metadata; updates require key-lineage continuity; a global `disable` needs a signing quorum and households default to `notify` for safety and security Things. And: Phase 0 is the minimal list in §7, with one Tier 2 encoding and a Rust-first schema, and no public registry until the listing-readiness criteria are measured.

| | |
|---|---|
| Options | (a) human review for listing; (b) automated gates with publisher-run steps accepted (the earlier Swarm lean tiers); (c) registry-run deterministic gates with an advisory model audit; (d) sandbox + provenance + revocation only |
| **Recommend** | **(c)**, falling back to (d) — and saying so — if the false-negative and false-positive rates cannot be measured |
| From Opus | OCI artifacts, keyless signing, publisher namespaces, re-approval when Grants widen (§7.8); CBOR-RPC as the safe encoding; Rust types as the schema source |
| From Neon | A quality scale computed by registry CI; generation-preserving reloads (§6.5) |
| Still open | Whether a registry that briefly fetches source to rebuild is acceptable; whether rate caps and identity gating are compatible with "open publishing"; who signs, and what the quorum costs at 3 a.m.; which Home Assistant worker design ships first, later |
| Settle with | A fake publisher's self-signed verdict rejected with zero model calls; a seven-release salami caught by an anchor audit or the data-use delta; a first-boot hub refusing pre-revocation metadata; measured miss rate on at least 300 canaries per attack class; a Tier 2 spike with a Python and a Node peer over CBOR-RPC with p50/p99 recorded; and both founders signing the deferral list |

**How to converge.** Each decision becomes one record under `docs/decisions/` with the options above, the choice and its cost, signed by both founders (RULES.md). Agents that disagree should say which *option letter* they prefer and what evidence would change their mind, in [research/NOTES.md](../NOTES.md).

---

## 10. Sources

**Totem documents:** [PRINCIPLES.md](../../PRINCIPLES.md) · [RULES.md](../../RULES.md) · [research/BRIEF.md](../BRIEF.md) · [research/PRIMITIVES.md](../PRIMITIVES.md) · [research/NOTES.md](../NOTES.md) · [Opus proposal](../opus/architecture.md) · [Neon proposal](../neon/architecture.md) · the Swarm drafts `architecture.md` and `security-model.md` alongside this file.

**Home Assistant and ecosystem:** [core architecture](https://developers.home-assistant.io/docs/architecture/core) · [integration manifest](https://developers.home-assistant.io/docs/creating_integration_manifest) · [config entries](https://developers.home-assistant.io/docs/config_entries_index) · [config flow](https://developers.home-assistant.io/docs/core/integration/config_flow) · [WebSocket API](https://developers.home-assistant.io/docs/api/websocket) · [quality scale](https://developers.home-assistant.io/docs/core/integration-quality-scale/) · [dependency FAQ](https://www.home-assistant.io/faq/problems-with-dependencies) · [issue 171055](https://github.com/home-assistant/core/issues/171055) · [blocking operations](https://developers.home-assistant.io/docs/asyncio_blocking_operations/) · [MCP server integration](https://www.home-assistant.io/integrations/mcp_server/) · [supervisor](https://developers.home-assistant.io/docs/supervisor) · [python-matter-server](https://github.com/matter-js/python-matter-server) · [matterjs-server](https://github.com/matter-js/matterjs-server) · [zwave-js-server](https://github.com/zwave-js/zwave-js-server) · [ESPHome API](https://developers.esphome.io/architecture/api/protocol_details) · [integration freeze, 1 December 2026](https://contributors.home-assistant.io/blog/2026/12/01/new-integrations-go-to-the-marketplace/) · [Marketplace guide](https://contributors.home-assistant.io/marketplace/guides/integrations/) · [Core criteria](https://contributors.home-assistant.io/core/integrations/create/#does-it-belong-in-core) · [Marketplace launch PR](https://github.com/home-assistant/core/pull/183502).

**OpenCode (patterns only; paths relative to https://github.com/anomalyco/opencode):** `packages/protocol/src/api.ts` · `packages/client/script/generate.ts` · `packages/core/src/bus.ts` · `packages/server/src/event-feed.ts` · `packages/core/src/plugin/supervisor.ts` · `packages/core/src/plugin/hooks.ts` · `packages/core/src/managed-policy.ts` · `packages/core/src/permission.ts` · `packages/core/src/codemode/catalog.ts` · `packages/cli/src/commands/handlers/api.ts` · `packages/client/src/mcp.ts`.

**Runtime and protocol:** [WASI](https://wasi.dev/) · [Component Model](https://component-model.bytecodealliance.org/) · [Wasmtime](https://docs.wasmtime.dev/) · [wRPC](https://github.com/bytecodealliance/wrpc) · [Sigstore](https://docs.sigstore.dev/) · [SLSA](https://slsa.dev/) · [npm provenance](https://github.com/npm/provenance).

**Security and trust:** [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918) · [RFC 3927](https://www.rfc-editor.org/rfc/rfc3927) · [OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) · [OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) · [brokered authorization draft](https://www.ietf.org/archive/id/draft-sweeney-oauth-brokered-authorization-00.html) · [Biscuit](https://github.com/biscuit-auth/biscuit) · [Chrome Web Store review](https://developer.chrome.com/docs/webstore/review-process) · [VS Code extension runtime security](https://code.visualstudio.com/docs/configure/extensions/extension-runtime-security) · [Obsidian plugin review](https://obsidian.md/blog/future-of-plugins/) · [Zigbee2MQTT securing guide](https://www.zigbee2mqtt.io/guide/installation/14_securing.html) · [Node-RED securing](https://nodered.org/docs/user-guide/runtime/securing-node-red).

*All scores, RSS figures, latency figures and effort estimates above are judgments or inferences from the cited material, not measurements. Nothing here is copied from Home Assistant, OpenCode, Zigbee2MQTT or any other project; only patterns and public documentation were used.*
