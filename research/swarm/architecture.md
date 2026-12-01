# Totem Architecture — Swarm Synthesis (final hardened draft)

**Status:** research proposal, 2026-12-01. Fan-in of eight research tracks, then hardened against one independent cross-family critique and four adversarial red-team passes (sandbox and supply chain, credentials, loops and physical safety, review-pipeline bypass). Judged against [PRINCIPLES.md](../../PRINCIPLES.md), [RULES.md](../../RULES.md) and the six primitives in [research/PRIMITIVES.md](../PRIMITIVES.md) (Event, Path, Schema, Adapter, Route, Grant). Nothing here is decided until the founders sign a decision record.

**Method and honesty notes.**

- **Clean room (Principle 12).** Every Rust, WIT, TOML and JSON sketch in this document is an original design and has not been compiled. Home Assistant, OpenCode, Zigbee2MQTT, openHAB, Zabbix and others are studied for architecture only, described in our own words and cited by public URL. OpenCode is cited by repo-relative path under <https://github.com/anomalyco/opencode>.
- **Estimates are labelled.** RAM, latency, cost, share and coverage figures are engineering estimates unless a public source is cited next to them. Nothing here is a benchmark result.
- **Home Assistant figures are a point-in-time snapshot** recorded by the freeze research on 1 December 2026 from the public sources listed; GitHub counts move, and derived ratios are marked *inferred*.
- **Vocabulary.** Adapter, Flow, Thing, Event, Path, Schema, Route, Grant. The Opus and Neon proposals use a different noun for the unit of extension; this document maps their terms and always says Adapter for Totem.
- **"Sink" is the generic word** for any storage Adapter. After hardening there are two precise contracts, `EventSink` (asynchronous, may drop) and `CommitStore` (synchronous, atomic); where the difference matters the text names one of them (§4.9.2).
- **Path examples** use a `/house/...` root (PRIMITIVES.md uses a different root word for the same idea) purely so that automated local-path privacy checks on this public repo never produce a false positive.
- **Hardening is folded in, not appended.** Where a review finding changed the design, the section states the new rule and tags it (`XF-n` for the cross-family critique, `RT-n` for a red-team finding). The complete finding-to-defence index is the **Adversarial Red-Team & Cross-Family Hardening Matrix** in [security-model.md](./security-model.md) §8.
- **Companions.** Security depth lives in [security-model.md](./security-model.md); the appreciative comparison of the Opus, Neon and Swarm proposals lives in [mind-meld.md](./mind-meld.md).

## Contents

1. Executive summary and Principles 1–12 alignment
2. Strategic context: the Home Assistant freeze and Totem's differentiation
3. Event-driven functional Rust core (Principles 3, 4, 5)
4. Everything is an Adapter (Principles 1, 2, 6, 8)
5. Multi-tier Adapter isolation and host-brokered radios
6. Clean-room OpenCode v2.4.1 pattern transfer (Principles 9, 11)
7. Day-1 Home Assistant ecosystem bridge and phased roadmap
8. Open questions (Principle 8 first)
9. Sources

---

## 1. Executive summary

1. **One spine, one envelope.** Every observable fact is an immutable `Event` with a bus sequence `(epoch, seq)`, a bus-stamped clock, a stable `ThingId`, a Path snapshot, a Schema reference, a retention class and a causal envelope. The kernel never parses a payload to route it, and **every causality and time field is written by the bus, never by the emitter** (§3.1, §3.5).
2. **Payloads are Schemas, not core enums.** Observations, occurrences, requests, settlements, lifecycle, policy decisions and audit entries are Schema *roles*; `totem-core` gains no type when new data arrives (§3.2).
3. **One Adapter contract for push, pull and outbound.** A poller turns ticks into the same Events a push source emits; a command is a request Event with a **mandatory deadline**, answered by `Accepted` then a settlement Event (§3.3).
4. **Flows are pure, versioned reducers.** `step(state, event, ctx) -> (next_state, Vec<Effect>)` with no I/O, clock or entropy; state carries an explicit version and a migration function; ordered maps and canonical CBOR keep derived idempotency keys stable (§3.4).
5. **Software loops are provably bounded; physical loops are damped per Thing.** A visited set, a hop ceiling, a continuation-depth ceiling and a per-trace fingerprint registry bound software cycles. Physical feedback is bounded by a **Thing-scoped actuation ledger**, per-Thing settle windows, zone-scoped oscillation detection that degrades instead of disabling, and interlocks in the owning Adapter (§3.5).
6. **Safety has a priority lane that one faulty sensor cannot starve.** Lane and risk come from a signed table, not from the publisher; the first edge into an alarm state is delivered with zero delay; repeated frames from one source are rate-limited per source (§3.5.2).
7. **Identity is a `ThingId`; supervision and addressing are separate namespaces.** Adapters supervise child Adapters in one tree; Things are mounted at mutable Paths in another; slot ownership across Adapters is a DAG. Grants attenuate over explicit `(Things | Path subtree) × Schemas` tuples, never over a supervision-path prefix (§4.2, §4.4).
8. **The core stores nothing; durability is two explicit, removable contracts.** A lossy asynchronous `EventSink` for telemetry and history, and a synchronous atomic `CommitStore` for Flow checkpoints, the grant epoch, revocation state and runtime configuration. Both are Adapters; both are absent in the CI-tested `realtime` profile; the default `standard` profile ships them visibly (§4.9).
9. **Three execution tiers, one contract, honest budgets.** Tier 0 vetted in-box Rust; Tier 1 Wasmtime + WASI 0.2 components for compiled-language guests (default); Tier 2 confined processes for radios, native SDKs, the vault, the credential broker and Home Assistant Python workers. Guest-side TLS is not the default: sockets and TLS belong to host-brokered egress. Pi 4/5 budgets include feed buffers and realistic Python worker sizes (§5).
10. **OpenCode-shaped, clean-room.** A directed crate DAG, one schema generating every surface, an encode-once event feed with per-subscriber **and aggregate** memory caps, a four-combinator policy algebra, catalogs as signed data (§6).
11. **The opening is trust, not Rust.** Home Assistant closed new Core integrations on 1 December 2026 and moved supply to a marketplace without signatures, sandboxing, audit or discovery. Totem's wedge is open publishing *with* a trust substrate and a mirror-first migration (§2, §7).
12. **A two-person team ships a vertical slice first.** Phase 0 is the kernel, the Cargo DAG, Rust-first schema codegen, WASI 0.2, one Tier 2 wire protocol, SQLite `EventSink`/`CommitStore`, host-brokered egress, the hardened enforcement point, `adapter-mqtt-ha-discovery`, `adapter-ha-link` and a pure Flow reducer with `simulate`. Everything else is explicitly deferred (§7.3).

### 1.1 Principles 1–12 alignment note

| # | Principle | Where this document honours it | Enforced by |
|---|---|---|---|
| 1 | Everything is an Adapter | §3.3, §4.2, §4.7, §5.2, §6.1 | Core crate has no Adapter-crate dependency; one manifest, one trait, one supervisor; no `if builtin` branch |
| 2 | Adapters stack | §4.2–§4.6, §5.6 | Supervision tree; `attenuate()` over scope tuples; reload policy by transport exclusivity |
| 3 | The core is an event stream | §3.1, §3.1.3, §6.4 | Invariant E1 (single spine); views are Adapters |
| 4 | Any Adapter in, out or both | §3.3 | One `Input`/`Output` contract; many-to-many routes |
| 5 | Push or pull must not matter | §3.3.2–§3.3.3 | Push/pull equivalence conformance suite; invariants A3, A4 |
| 6 | Generalise to Things | §4.8 | Device-word lint; 14-row generality table with zero core types |
| 7 | Aggregate → control → anything | §2.8, §3.4.6 | Same reducer for metrics, convergence and trigger→action |
| 8 | The server knows nothing by default | §3.6, §4.9, §5.7, §6.8, §8.1 | No filesystem-write symbol in core; no secret type linked into `totemd`; zero-storage CI profile; `system.retention@1` boot Event |
| 9 | No UI in the core | §6.7 | Descriptors are data; panels are sandboxed client bundles; approval chrome is host-rendered |
| 10 | It drives things for you | §2.8, §3.4.3, §6.5 and [security-model.md](./security-model.md) | Flow-as-principal, simulate-before-activate, audit Events |
| 11 | Rust core, OpenCode-shaped | §6 | Crate DAG CI, generated surfaces, drift checks |
| 12 | Never copy code | Whole document | Original sketches; pattern + path citations only |

**Principle 8 is the architectural baseline:** *the server knows nothing by default; Adapters hold the secure connections; nothing is stored unless a storage Adapter is installed.* Where security or durability pulls against it, the principle is kept, the exact reconciliation is stated in §4.9 and §5.7, and the residual trade-off is listed candidly under §8.1 rather than smoothed away.

### 1.2 `RULES.md` escalation order & settled `PRIMITIVES.md` decisions

Every feature in this design follows the strict `RULES.md` placement ladder (stopping at the first "yes") and builds on the settled baseline in [research/PRIMITIVES.md](../PRIMITIVES.md):

1. **Escalation order (`RULES.md`):** **Flow / config** (compose existing Adapters, Routes, Schemas) → **new Adapter** (protocols, accounts, storage, APIs, UIs, engines, agents) → **new Schema** (never a new type in core) → **Core ADR** (`docs/decisions/NNNN-title.md` proving the six primitives cannot express it).
2. **Strict vocabulary (`RULES.md` Rule 10):** `Adapter`, `Flow`, `Thing`, `Event`, `Path`, `Schema`, `Route`, `Grant` throughout Totem's own model (never `plugin`, `integration`, `entity`, or `device` except when quoting external systems or mapping prior proposals).
3. **Settled primitive decisions (`PRIMITIVES.md` Decisions 1–6):**
   - **Stable IDs backing Paths:** immutable `UUIDv7`/`ULID` (`ThingId`) + generation counter; `Path` is a mutable mount; hardware swap mints a new ID unless explicitly migrated (§4.2).
   - **Last values & storage:** in-memory `retained` schemas in bus memory (`Latest` map) close cold-start races without disk persistence; optional last-value cache, full history, and durable stores remain removable Adapters (`EventSink` / `CommitStore`, §3.1.2, §4.9).
   - **Grant enforcement in core / policy as an Adapter:** the bus checks every Event against a compiled fail-closed grant cache; the policy Adapter writes Grants and can never self-elevate; off-bus sandbox/egress/hardware capabilities live in the manifest and Gate 2 capability-diff CI (§4.4; [security-model.md](./security-model.md) §4–§5, §7.3).
   - **Request/response via Events:** commands are request Events with `correlation_id` and mandatory `deadline_ms`; the owning Adapter emits confirmation/settlement Events and the bus emits `request.rejected` (`no_route` | `denied` | `timeout`) (§3.3.4).
   - **Schema evolution:** major version in the Schema name (`brightness@1`) plus translation (lens) Adapters between majors (§4.8.3).
   - **Security refinements:** `ephemeral` Schema tag excluded from storage and LLM Adapters even under `/**`; bus-owned causality/`hop_count` + Thing-scoped actuation ledger alongside per-Grant rate limits; session control-flow taint + host-rendered `ask` approvals for LLM prompt injection; and breaking the Principle 8 credential exfiltration triangle via process-isolated `vault.sealed` / `auth.broker` ([security-model.md](./security-model.md) §1.3, §3–§6).

---

## 2. Strategic context: the Home Assistant freeze and Totem's differentiation

### 2.1 The decision

On **1 December 2026** Home Assistant's contributor blog published *"New integrations now go to the Home Assistant Marketplace"* [S1]. The rule is a hard stop, not a pause:

> "Starting today, we are no longer accepting new integrations into Home Assistant Core. New integrations only come into Core through our own curation." [S1]

Existing Core integrations are unaffected ("Fixes, improvements, and new features are as welcome as ever"). The post states **no end date, no capacity target and no reopening condition** (*inferred from the text*) [S1]. New Core entries are invitation-only:

> "We pick the integrations we think belong in Core, and invite them in... You can't apply for it, and that is on purpose. A list of requests would just bring back the same waiting line we are trying to get rid of." [S1]

For already-open pull requests: "We may invite a few of them in. We will close the others, with a pointer to the Marketplace." On moving existing integrations out: "Maybe, someday" — "Nothing has been decided yet" [S1]. The stated reason is capacity: **"The simple truth is we can't keep up."** The replacement is the Marketplace built into Home Assistant since 2026.11: "You own your integration. You release when you want. A fix can reach users the same day you write it." [S1]

### 2.2 What closed and what stayed open

| Path | Status after 1 December 2026 | Source |
|---|---|---|
| New integration PRs into `home-assistant/core` | **Closed.** No application process | [S1] |
| New Core integrations | **Invitation-only curation** | [S1] |
| Existing Core fixes and features | Open, unchanged | [S1] |
| Marketplace publishing | Open to anyone, self-service, no project review | [S1][S2] |
| Core device auto-discovery | Core only; Marketplace integrations are not suggested | [S1] |
| Brand/partner route | "Works with Home Assistant" partner programme | [S1] |
| Existing Core integrations moving out | "Maybe, someday"; nothing decided | [S1] |
| End date or reopening condition | None stated (*inferred*) | [S1] |

### 2.3 The execution in numbers (snapshot, 1 December 2026)

| Metric | Value | Reading | Source |
|---|---:|---|---|
| New-integration PRs closed in the sweep | **103** | Immediate bulk closure | [S1], GitHub search |
| Reported total PRs closed that day (all kinds) | **252** | Integration PRs ≈ **40.9%** of the day's closures (*inferred*) | GitHub |
| First bulk closure | **15:25:31Z** | Action began minutes after publication | GitHub |
| Oldest casualty | **#130281 "Add CCL Electronics integration"**, opened 2024-11-10 | **751 days** in queue (≈2.06 years, *inferred*) | [S15] |
| Median age at closure (100 most recent new-integration PRs) | **60 days** | Typical wait was two months | GitHub sample |
| Swept PRs older than 180 days | **14 of 100** | 14% of the sample | GitHub sample |
| Swept PRs older than 365 days | **3 of 100** | 3% waited over a year | GitHub sample |
| `manifest.json` files under `homeassistant/components/*` | **1,603** | Upper bound on in-tree integrations (some are helpers) | [S17] |
| Open PRs in `home-assistant/core` | **1,033** | Queue still full when the door closed | GitHub |
| Open issues + PRs | **3,738** | Review load is broader than new integrations | GitHub |
| `CODEOWNERS` integration-owner accounts | **814** | ≈**2.0** manifests per owner account (*inferred*); not a maintainer headcount | [S16] |
| Open Home Foundation full-time staff | **">50 people full-time"** | Finite staff capacity | [S5] |
| 2026.11 new integrations | **38** | Last "normal" release | [S6] |
| 2026.11 PRs / contributors | **5,827 / 557** | ≈**10.5** PRs per contributor that month (*inferred*) | [S6] |
| `hacs/default` open PRs | **574** | The pre-freeze marketplace queue was already a bottleneck | [S18] |
| `hacs/default` oldest open PR | **9 March 2026** | ≈**9 months** at snapshot (*inferred*) | [S18] |
| `hacs/default` merged in 2026 | **5,437** | ≈**453/month**; 574 open ≈ 1.3 months of merges with a much longer tail (*inferred*) | [S18] |
| Share of open Core PRs closed in one sweep | **103 / 1,033 ≈ 10.0%** | One day removed a tenth of the queue (*inferred*) | GitHub |

Caveats: the 1,603 figure is a directory count, not a vendor-integration count; the 814 figure is distinct owner accounts in `CODEOWNERS`; community threads describe pre-freeze listing backlogs of "1.5–2 years" [S9].

### 2.4 The run-up

| Date | Event | Significance | Source |
|---|---|---|---|
| Nov 2024 | Integration Quality Scale makes **Bronze the minimum** for new Core integrations | Review cost per integration rises | [S12] |
| Jan 2025 | PR **#134537** enforces Bronze | The bar becomes a gate | [S13] |
| Sep 2025 | PR **#151486** freezes the alert integration: "We don't want to maintain such integrations." | Burden logic predates AI volume | [S14] |
| Jul 2026 | Open Home Foundation **AI policy**: "Pull requests that look like unreviewed AI output are closed without review." | AI volume becomes an explicit review risk | [S4] |
| Sep 2026 | Marketplace PR **#183502** merges the community store into Core (`+60,793 −6`), shipped in 2026.11; standalone installs blocked from 2026.11 | The replacement channel exists | [S7][S6] |
| 4 Nov 2026 | 2026.11 ships **38 new integrations**, **5,827 PRs by 557 people** | The volume the freeze is meant to stop | [S6] |
| 1 Dec 2026 | Announcement and bulk sweep | Hard stop | [S1] |

### 2.5 The structural concession

| Capability | Core | Marketplace after 1 December 2026 | Consequence | Source |
|---|---|---|---|---|
| Auto-discovery | Core can suggest a matching integration | **Not suggested**; called "the most obvious" gap | New devices become manual setup | [S1] |
| Signatures / checksums | Review plus pinned requirements | "There are no signatures or checksums on what is installed" | Users cannot verify publisher or artifact | [S7] |
| Sandboxing | None; in-process Python | **None**; code runs inside the hub process | A bad integration can read secrets, crash or stall the process | [S23][S6] |
| Audit | Human review before merge | "Not tested, audited, or supported by the Home Assistant project" | Trust shifts to the user after a one-click warning | [S6] |
| Application | PR queue | Self-service listing; Core invite-only | Two-tier ecosystem | [S1] |
| Exit | n/a | "Maybe, someday" | No committed path for Core owners | [S1] |

Home Assistant moved from *open contribution with review* to *open publishing without a trust substrate*. Totem can offer **open publishing with a trust substrate**.

### 2.6 What the numbers prove

| Announcement claim | Same-day measurement | Gap |
|---|---|---|
| "We can't keep up." | 1,033 open PRs; 3,738 open issues+PRs; 814 owner accounts; >50 staff | Capacity is the constraint; no published maintainer count |
| "People wait weeks or months." | Median 60 days; 14% >180 days; 3% >365 days; max 751 days | "Weeks or months" understates the tail |
| "The Marketplace is good enough to start." | No discovery for new integrations, no signatures/checksums, no sandbox, no project audit | Good enough to distribute, not to trust |
| "You can't apply for it." | Invite-only; "brands we want to support" and "partners" named as curation inputs | Access is relationship-shaped |
| "Closing your PR is not a judgment of your work." | 103 closures with near-identical text; one after 751 days | A single-bit decision after years of waiting |

Five conclusions:

1. **Review capacity is the scarce resource.** 1,603 manifests, 814 owner accounts, 38 new integrations and 5,827 PRs a month. Human review cannot scale linearly with integration count; the freeze is rational admission control.
2. **The queue was already the product failure.** A 60-day median, a 751-day maximum, 574 open marketplace PRs with a 9-month-old head.
3. **The replacement solves distribution, not trust.** The project says so itself: "Not completely" ready [S1].
4. **Curation without a process is a relationship gate.** Moving access from code review to business development is the two-tier criticism, and it is structurally fair.
5. **AI is the accelerant, not a measured cause.** The July 2026 policy is evidence of concern; no percentage of AI-generated PRs has been published. Any "X% AI" figure is unsourced.

**The arithmetic that makes per-version human review impossible (*estimate*).** At 10,000 Adapters × 4 releases a year = 40,000 versions: a careful two-hour review is **80,000 hours/year ≈ 40 full-time reviewers**; even a 20-minute triage is **13,333 hours ≈ 6.7 FTE**. A two-person core team cannot sit in that path. And reviewing only the *first* version is backwards from attacker incentives: the malicious change arrives later, when the Adapter already has users, credentials and grants.

| System | What is reviewed | Bottleneck | Lesson | Source |
|---|---|---|---|---|
| Home Assistant Core | New integrations, by humans, every PR | Linear reviewer capacity | The queue, not the catalogue, is the constraint | [S1] |
| HA Marketplace | Nothing by default | Listing backlog and trust | Removing review without adding technical trust yields neither scale nor safety | [S7] |
| Obsidian | Every version, automatically | (was) manual first-submission queue | Automated per-version review cleared **2,300** queued submissions in days; failing versions leave search within 24 h | [S43] |
| VS Code Marketplace | Every publish: AV, detonation, signature and secret scanning | Malware triage | Scanning is necessary but insufficient: the extension host has the editor's own permissions | [S44] |
| Chrome Web Store | Every submission and update | Review latency of days to weeks | Banning remotely hosted code shrinks the static surface | [S45][S60] |
| Homey | Human review (up to two weeks) plus an AI pre-review CLI returning approve / request-changes / reject | Human reviewer | An LLM pass is productisable — as one gate, never the boundary | [S56][S61] |

### 2.7 The opening, and why Rust is not the moat

The freeze is a supply-side fix to a demand-side problem: it does not reduce the number of devices, protocols, clouds or developers; it moves them to a channel without discovery or trust. Three consequences: **developers are mobile** (103 projects ejected in a day, 574 queued, 5,437 merged in 2026); **users still need discovery**; **trust is the differentiator**.

Users do not buy Rust. Rust enables memory safety, no global interpreter lock and a small deterministic core; the defensible assets are:

| Layer | Totem asset | Why defensible | Principle |
|---|---|---|---|
| Trust substrate | Sandbox, Grants, signed registry, audit | An in-process Python architecture makes this a rewrite, not a feature | 8, 10, RULES #7 |
| Time machine | Event log, replay, simulation | A recorder of state changes is not an event log; counterfactual replay is a different architecture | 3, 10 |
| Cross-domain Schema | Open Schemas for home, car, finance, calendar, AI | Fixed domains force a custom integration per domain | 6, 7 |
| Migration | `adapter-ha-link`, `adapter-ha-host`, importers | Switching cost is the main adoption barrier | 1, 2, 4 |
| Developer supply | Automated conformance, minutes to list (*target*) | The queue is the pain; developers are mobile | 1, 11 |
| Rust core | Performance, memory safety | Enabler, not the pitch | 11 |

*(Rendered & verified: [`diagrams/01-ha-vs-totem-adapters-flows.svg`](./diagrams/01-ha-vs-totem-adapters-flows.svg))*

```mermaid
flowchart LR
  subgraph HA["Home Assistant after 1 Dec 2026"]
    D1["Developer"] --> Q1["Core PR queue<br/>median 60 days, max 751 days"]
    Q1 --> X1["Closed: invitation only"]
    D1 --> M1["Marketplace<br/>self-service"]
    M1 --> U1["User install<br/>no signature, no sandbox, no audit, no discovery"]
  end
  subgraph TT["Totem (proposed)"]
    D2["Developer"] --> P2["totem adapter publish"]
    P2 --> G2["Six automated gates<br/>on every version"]
    G2 --> R2["Signed registry<br/>attestations only"]
    R2 --> L2["Local discovery match<br/>registry never learns it"]
    L2 --> S2["Sandboxed Adapter<br/>declared Grants, audit Events"]
  end
  X1 -. "displaced supply" .-> D2
```

### 2.8 Differentiation pillars

**Pillar 1 — "A Jarvis that drives your home" (Principle 10).** Home Assistant asks the user to translate intent into its grammar: trigger, condition, action, template, helper, target [S52]. Its 2026.11 traces and action history are genuinely good but *retrospective* [S6]. Totem reverses the burden:

| Guarantee | Totem mechanism | Home Assistant today |
|---|---|---|
| Intent, not YAML | User or agent states the outcome; the flow engine proposes a typed Flow draft; MCP and Code Mode are authoring surfaces | Trigger/condition/action editor, templates, helpers |
| Counterfactual preview | Shadow dispatcher plus stubbed invoker: `simulate(range)` | Traces after the run |
| Least privilege | Each Flow is a principal; Grants derive from the Schemas it touches; sensitive Schemas default to ask/deny | An automation runs with the process's ambient authority |
| Audit | Cause-linked Events plus a hash-chained audit Sink Adapter | Logbook and action history; observational, not tamper-evident |

The user is the **approver, not the compiler**: propose → simulate → approve a *Grant*, not a YAML file. "Deterministic" has a precise meaning: Flow evaluation is deterministic given the recorded Event sequence and stubbed external responses; Adapters are not. The simulation must record or fixture external reads, declare side-effect classes and report divergence.

**Pillar 2 — Aggregate → Control → Anything (Principle 7).**

| Stage | Totem | Cross-domain example | Home Assistant analogue |
|---|---|---|---|
| Aggregate | Every source is a Thing speaking Schemas; every observation is an Event on one stream (Zabbix-style) | Car battery, bank balance, next calendar event, LLM usage and room temperature in one graph | Entity domains; car, bank and calendar are custom or absent |
| Control | Any writable Schema member is a request Event; the owner confirms | Lock car, set charge limit, notify, pre-condition cabin | Services per domain |
| Anything | A Flow is routes plus a pure transform (Zapier-style) | "Car below 40%, event within 12 h, low tariff → charge, notify, log cost" | Automation YAML without a cross-domain type system |

Caveats: aggregation is not storage (§4.9); "anything" is composition under Grants, not ambient authority; cross-domain Schemas need governance (a curated standard package with vendor extensions) or the Schema layer becomes a new silo.

**Pillar 3 — Time-travel replay and deterministic dry-run.** A recorder that batches roughly every 5 seconds, purges detail after 10 days by default and keeps hourly statistics only for some entities is not a replay log [S21][S22]. Totem's Event is an immutable fact with a cause id; a Sink Adapter can retain the exact sequence.

| Test | Replay input | Stubbed | Output |
|---|---|---|---|
| New Flow | 14–30 days of Events | All requests | Fired count, would-call list, conflicts, policy denials, estimated cost |
| Adapter version bump | Recorded Adapter outputs | Hardware writes | Divergence report against the previous version |
| Migration cutover | Mirrored Home Assistant Events | Home Assistant actions | Double-execution check |
| Grant or policy change | Same Events | Requests | What would be denied, what would ask |

Product target window: **14–30 days** (14 covers two weekly cycles, 30 covers monthly billing). Replay is not free — 200 channels at 1 Hz for 30 days ≈ **518 million samples ≈ 4–8 GB** compressed (*rough estimate*) — and it exists only if a Sink Adapter is installed (Principle 8, §8.1). Simulation must be enforced by the invoker (a `simulate` flag that rejects `ExternalNetwork` and `MutatePhysical` effects), not by Adapter goodwill.

```rust
pub enum SimulateMode { DryRun, Shadow }

pub enum SideEffect {
    Read, MutateLocal, MutatePhysical, SecuritySensitive, Financial, ExternalNetwork,
}

pub struct SimulationReport {
    pub fired: Vec<FireRecord>,
    pub would_emit: Vec<RequestIntent>,
    pub denied: Vec<GrantDenial>,
    pub divergence: Vec<Divergence>,
    pub estimated_cost: Option<Money>,
}
```

**Pillar 4 — Protocol-first 80/20.** "Native" does not mean from scratch; radios cannot live in WASI (§5.6).

| Protocol / ecosystem | Totem Adapter route | Tier | Why | Source |
|---|---|---|---|---|
| Matter | Speak the proven Matter server's API first; native stack later if justified | 2 | Open standard over IP/Thread; cameras in Matter 1.5 | [S25][S34] |
| Thread / border router | Border-router REST plus mDNS/DNS-SD; expose border-router Things | 2 | Separate daemon; TREL, NAT64 and multi-router are hard | [S26][S35] |
| Zigbee | Zigbee2MQTT over MQTT first; a native coordinator Adapter later | 2 | Decoupled path is fastest | [S32][S33] |
| Z-Wave | The Z-Wave JS server WebSocket contract | 2 | Proven out-of-process driver | [S27] |
| ESPHome | Native API over TCP 6053, persistent push; Bluetooth proxies | 1/2 | Huge DIY base; push, not poll | [S28] |
| MQTT + HA Discovery | Consume the discovery topics; emit the same Events as a native Adapter | 1 | Covers Zigbee2MQTT, Tasmota, ESPHome-over-MQTT, DIY | [S29] |
| HomeKit | Bridge (accessory server) and controller as separate Adapters | 1/2 | Local Apple ecosystem | [S30][S31] |
| BLE proxies | `ble.scanner` Adapter plus a remote scanner for workers | 1 + host broker | Avoids OS Bluetooth stacks inside workers | [S28] |

The "80/20" is an estimate to be validated against install counts; public analytics are aggregate and no per-integration install table was verified [S36]. The long tail of vendor clouds is what `adapter-ha-host` is for.

**Pillar 5 — Day-1 zero-friction migration** is specified in §7.

**Pillar 6 — Developer experience wedge.**

| Stage | HA Core before the freeze | HA Marketplace after | Totem target |
|---|---|---|---|
| Scaffold | Fork Core; manifest, config flow, tests, quality scale | Repository plus a store manifest | `totem adapter new`: manifest, WIT world, Schemas, conformance tests, local harness |
| Submit | PR; median 60 days, max 751 | Self-service; 574 open, oldest 9 months | `totem adapter publish` to an OCI registry |
| Review | Human maintainers | None after listing | Automated gates on every version; optional "verified" badge with published criteria |
| Discovery | Manifest matchers in Core | Not suggested | Discovery Adapter evaluates signed manifest matchers locally |
| Isolation | In-process | Same | Tier 1 WASI or Tier 2 confined process |
| Provenance | Git plus review | None at launch | Sigstore keyless + OCI digest + SBOM, verified at install and boot |
| Update | Monthly train | User-initiated; restart | Independent version; hot reload; last-good rollback |
| Time to list | 60–751 days measured | Queue-dependent | **Under 15 minutes** of automated checks for a first version (*target, not measured*); later versions are rate-limited per publisher |

The displaced-developer funnel: **wrap** (run the existing Python integration under `adapter-ha-host` with a thin Totem manifest) → **bridge** (expose it through MQTT discovery or a native Adapter, using the old integration as a reference, never as code) → **port** (hot paths to a WASM component) → **list** (automated gates, no invitation).

### 2.9 Competitive position and proof metrics

*Totem column is proposed, not shipped.*

| Dimension | Home Assistant after the freeze | Totem (proposed) |
|---|---|---|
| Unit of extension | Python integration, in-tree or Marketplace | **Adapter**: WASM or process, built-in or external |
| Admission | Invite-only Core; self-service Marketplace | Automated gates + signed registry; optional human badge |
| Isolation | None | WASI Tier 1 or confined Tier 2 with device Grants |
| Discovery | Core only | Manifest matchers honoured by a local discovery Adapter |
| Automation | Trigger-condition-action | Conversational Flow authoring plus simulation |
| Simulation | Traces after the fact | Replay before activation |
| Data model | Fixed entity domains | Open, versioned Schemas |
| Agent support | Intent pipeline plus an MCP server integration [S55] | MCP, CLI, Code Mode generated from the same Schemas; agents are principals with Grants |
| Storage | Built-in recorder | Sink Adapter, optional under Principle 8 |
| Community | 1,603 manifests and a huge knowledge base | New; must earn trust |

| Claim | Metric | Proposed target | Status |
|---|---|---|---|
| Migration fidelity | % of mirrored entities mapped to non-passthrough Schemas | ≥95% | Proposed |
| Zero double execution | Duplicate physical requests in a 14-day shadow | 0 | Proposed |
| Replay usefulness | Simulated vs actual request divergence | <5% for deterministic Flows | Proposed; no baseline |
| Replay speed | Simulate 30 days across 200 channels | <60 s | Estimated; benchmark needed |
| Developer experience | Median scaffold-to-listed | <15 min automated | Target |
| Security | Signed artifacts; least-privilege manifests; revocation time | 100%; 100%; <1 h | Target |
| Reliability | Core stalls caused by Adapters | 0 | Target |


**Scope note for a two-person team (XF-3).** The pillars above describe the destination. The order of construction is in §7.3: the mirror and MQTT-discovery Adapters prove the spine first; hosted Python workers, the three-vendor audit panel and the client panel SDK come later.

---

## 3. Event-driven functional Rust core (Principles 3, 4, 5)

Both existing proposals reached the right conclusions from different directions; this section follows them rather than replacing them.

| Opus proposal | Neon proposal | This synthesis |
|---|---|---|
| Thing, Interface, Member, Sample, Cause; bus with exact and coalesced delivery; automation engine as an extension | Node, Capability, Signal, Command, Stream, Event, Edge; dual durable/ephemeral bus; bounded SSE feed with resync; durable DAG timers | Thing, Schema, Path, Event, Route, Grant; one bus with Reliable/Latest delivery plus priority lanes; Flows as pure reducers inside a flow-engine Adapter; durable timers only when a `CommitStore` Adapter is present |
| `Cause { id, parent, principal, on_behalf_of, correlation }` | Per-aggregate `seq`; HLC ordering flagged open | Cause extended with `trace`, `flow`, `hop`, `visited` and a continuation depth, all written by the bus; `seq` split into global bus seq + per-Thing revision + epoch; HLC specified |
| Risk classes on members | `side_effect_class` on commands | Risk resolved from the owner-signed risk binding for the target (the Schema's own label is a publisher claim), never trusted from the requester; the request carries only `risk_hint` |
| Overflow fails the stream and the client resyncs | Bounded queue per subscriber, `Last-Event-ID`, connected marker | Same two classes plus reserved Safety/Security lanes and a per-route overflow contract |
| `automation.rule@1` Thing, `simulate(range)` | Declarative DAG with durable execution state, dry-run replay | Flow definition as data, reducer purity as a trait contract, replay driven by a virtual clock and an effect transcript |

OpenCode prior art (patterns only): a schema-first protocol with generated clients, an event feed with a bounded per-subscriber queue where overflow fails only that connection, and a supervisor that keeps the last good generation — `packages/core/src/bus.ts`, `packages/server/src/event-feed.ts`, `packages/protocol/src/groups/event.ts`, `packages/core/src/plugin/supervisor.ts` in <https://github.com/anomalyco/opencode>.

*(Rendered & verified: [`diagrams/02-fp-core-event-stream-flows.svg`](./diagrams/02-fp-core-event-stream-flows.svg))*

```mermaid
flowchart TB
  subgraph SRC["Source Adapters"]
    PUSH["Push Adapter<br/>MQTT, ESPHome, webhook"]
    POLL["Poll Adapter<br/>tick, fetch, dedupe"]
    CLK["Clock and timer Adapter"]
  end
  subgraph BUS["Core bus - RAM only"]
    ING["Ingress<br/>validate Schema, check Grant,<br/>stamp seq, bus time, trust clamp"]
    CAU["Causality gate - bus-owned<br/>trace, hop, visited, continuation depth"]
    LEDGER["Thing actuation ledger<br/>per-Thing budget and settle window"]
    LANES["Priority lanes<br/>Safety, Security, Control, Telemetry, Bulk<br/>per-source rate limit, edge first"]
    LATEST["Latest map<br/>lane-weighted eviction, never on disk"]
  end
  subgraph SUB["Subscriber Adapters"]
    FLOW["Flow engine Adapter<br/>pure versioned step reducers"]
    VIEW["View Adapters<br/>HTTP and SSE, MCP, CLI"]
    OWN["Owning Adapter<br/>handles requests, holds the interlock"]
    ESINK["EventSink Adapter<br/>async, lossy, optional"]
  end
  CSTORE["CommitStore Adapter<br/>sync, atomic, optional"]
  PUSH --> ING
  POLL --> ING
  CLK --> ING
  ING --> CAU
  CAU --> LEDGER
  LEDGER --> LANES
  ING --> LATEST
  LANES --> FLOW
  LANES --> VIEW
  LANES --> OWN
  LANES --> ESINK
  FLOW -- "Effects become request Events" --> ING
  OWN -- "Accepted, then settlement Event" --> ING
  LATEST -- "initial snapshot" --> VIEW
  FLOW -. "checkpoint: state, outbox, timers" .-> CSTORE
  CSTORE -. "outbox dispatch after commit" .-> ING
```


### 3.1 The Event spine

#### 3.1.1 The envelope

The kernel knows exactly one event type. It is deliberately boring.

```rust
// totem-schema — wire types, no runtime, no business semantics.
pub struct Event {
    // Identity and ordering
    pub id: EventId,                 // ULID/UUIDv7, time-sortable, never reused
    pub epoch: EpochId,              // bus authority generation; changes on restart
    pub seq: u64,                    // bus-assigned, monotonic within epoch, gap-free
    pub revision: Option<Revision>,  // per-Thing monotonic, assigned by the CommitStore at the commit point
    // Time
    pub hlc: Hlc,                    // (wall_ms, counter, node_id) stamped by the bus at ingest, never by the emitter
    pub observed_at: Option<Timestamp>, // source/device time: untrusted metadata, never used for ordering
    pub ingested_at: Timestamp,      // bus receive time, for latency accounting
    // Subject
    pub thing: ThingId,              // stable identity; never a Path
    pub path: Path,                  // name at emit time; a snapshot, not identity
    // Shape
    pub schema: SchemaRef,           // name@major + minor + content hash
    pub retention: Retention,        // effective class, never wider than the schema allows
    pub quality: Quality,            // Good | Stale | Assumed | Estimated | Substituted | Bad
    // Causality
    pub cause: Cause,                // see §3.5.1; written by the bus; includes provenance
    pub trust: Trust,                // min(emitter claim, schema.max_trust, manifest ceiling)
    pub labels: Labels,              // privacy | financial | ... ; sticky along the cause chain
    // Payload
    pub payload: PayloadBytes,       // canonical CBOR; validated at ingress, opaque to the kernel
}
```

- **`seq` is a feed cursor, not a domain fact.** It is assigned at ingest and is monotonic **within an epoch**; `(epoch, seq)` is the cursor. This is the key reconciliation with Principle 8 (§3.6).
- **`revision` is per Thing and only for durable projections.** It gives read models optimistic concurrency (`expected_revision`). It is assigned **atomically at the commit point** by the `CommitStore` Adapter (§4.9.2), never asynchronously by a lossy sink. `expected_revision` is valid only for Things whose Schema is committed; a request that carries it for any other Thing is rejected with `revision_unavailable` instead of racing sink lag (XF-1.2). Without a `CommitStore` there is no revision and no durable projection.
- **`hlc` is bus time, stamped at ingest**, following the standard send/receive rules of hybrid logical clocks for cross-node ordering ([HLC paper](https://cse.buffalo.edu/tech-reports/2014-04.pdf)). `observed_at` is whatever the source claims and is never an input to watermarks, backoff, suppression windows or timers (RT-3-03). A source timestamp more than 60 seconds ahead of bus time (*default to be tuned*) is flagged with `clock.skew@1`; because ordering never depends on it, a lying source can no longer stall aggregation. On a board without a battery-backed clock the bus starts `Unsynced` (§3.6).
- **`path` is a snapshot.** Renaming never rewrites history. Routes, Grants and history pin to `thing`, as PRIMITIVES.md decides. Path globs resolve at route compile time; a wildcard route may opt into `dynamic` matching for newly mounted Things, otherwise it is pinned to the resolved id set.

#### 3.1.2 Retention classes

```rust
pub enum Retention {
    Ephemeral, // live only: never persisted, never delivered to a Sink or LLM Adapter
    Latest,    // latest value per (Thing, Schema) kept in bus memory; never on disk
    Log,       // Latest plus append to an EventSink Adapter, when one is installed
}
```

The Schema declares `max_retention`; an emitter may request narrower, never wider: `effective = min(schema.max_retention, emitter.request)`.

- `Ephemeral` covers PINs, auth handshakes, discovery candidates and (if the user chooses) precise location. It is enforced **structurally**: the bus will not hand an Ephemeral Event to any Adapter whose manifest declares the `sink` or `llm` role, even with a route on everything (RULES.md rule 4; PRIMITIVES invariant 11).
- `Latest` is the retained-Schema decision already recorded in PRIMITIVES.md: a bounded in-memory map keyed by `(ThingId, SchemaId)`, handed to new subscribers as their initial snapshot, never written to disk. Eviction is lane-weighted: `safety` and `security` entries are pinned and `telemetry` is evicted first, so a chatty sensor can never push out a lock state (XF-1.6).
- `Log` requires an `EventSink` Adapter. Without one, `Log` degrades to `Latest` and the bus emits `retention.degraded@1` once per Schema at boot, so the mode is observable rather than silent.

#### 3.1.3 The stream is the only API

MCP, HTTP/SSE, WebSocket, the CLI and every client are **Adapters that translate a protocol into Events and request Events**. They have no private endpoint and no privileged read path (Principles 1, 3, 9; RULES.md rule 1).

```rust
pub struct View {
    pub routes: Vec<CompiledRoute>,   // what it may receive
    pub grants: GrantSet,             // checked per event, including ephemeral schemas
    pub delivery: DeliveryClass,      // Reliable or Latest
    pub encoding: Encoding,           // JSON projection | CBOR | protobuf
}
```

| View | Mechanism | Used by |
|---|---|---|
| **Live exact** | Reliable route from an `(epoch, seq)` cursor; ordered; overflow closes the stream with `resync_required` | CLI `watch`, audit tail, debugging, edge bridges |
| **Live coalesced** | Initial snapshot from the `Latest` map, then latest-per-key updates; never overflows | Dashboards, phone, TV, watch |
| **Current query** | Request Event to the state-cache Adapter (or a read of the `Latest` map for retained Schemas) with a typed response Event | `get`, MCP `get_state` |
| **History query** | Request Event to the history Sink Adapter; the response is a stream of Events with the same correlation id | Charts, `history`, simulation input |

MCP mapping is generated, not hand-written: an Observation-role Schema becomes a resource; a Request-role Schema becomes a tool whose `destructiveHint` comes from the resolved risk and whose `idempotentHint` comes from the action's metadata; a subscription is a Route; an `ask` decision becomes an MCP elicitation.

#### 3.1.4 Ordering and resume

```text
cursor = (epoch, seq)
```

- If `cursor.epoch == bus.epoch` and `cursor.seq >= oldest_retained_seq`: replay the ring/Sink, then go live.
- If the epoch changed: return `resync_required` plus a snapshot of the `Latest` map and a connected marker, because sequence is not continuous across the restart.
- If `cursor.seq` is older than retention: the same resync. Overflow fails only that connection; it never backpressures the core.

#### 3.1.5 Envelope invariants

| # | Invariant |
|---|---|
| E1 | Every observable change is an Event; no state is mutated without one. A client showing a value obtained by a private query is a bug. |
| E2 | An Event is immutable after emission. Corrections are new Events with `cause.parent` pointing at the original. |
| E3 | `seq` is strictly increasing and gap-free within an epoch; `(epoch, seq)` is the only feed cursor. |
| E4 | `revision` is strictly increasing per Thing, assigned only for committed Schemas, and only by the `CommitStore` Adapter inside the commit transaction. |
| E5 | `thing` never changes; `path` is a snapshot and may change between Events. |
| E6 | The payload validates against the exact `(name, major, minor, hash)`. An unknown major is rejected at ingress; an unknown minor is accepted only if the hash matches a registered Schema. |
| E7 | `effective retention <= schema.max_retention`; Ephemeral Events never reach Sink or LLM Adapters. |
| E8 | The kernel never parses a payload to route. Routing uses envelope fields, Schema id and declared Schema metadata only. This is what keeps device words out of the core (RULES.md rule 9). |

### 3.2 Payload Schemas, commands and Effects

#### 3.2.1 Schema roles instead of a core enum

RULES.md forbids adding a core type for new data. The seven event families are therefore **Schema roles** in a standard Schema pack.

```toml
# std-schemas/power/observed.schema.toml
[schema]
name = "power.observed"
version = "1.0.0"
role = "observation"          # observation | event | request | settlement | lifecycle | decision | audit | metric | job
subject = "power@1"           # the value schema
retention = "latest"          # ephemeral | latest | log
lane = "telemetry"            # a claim: the effective lane comes from the signed lane table (§3.5.2)
quality = "measured"          # measured | inferred | assumed
coalesce = true
```

```rust
// Generated per installed schema pack into totem-std-schemas and every Adapter SDK. NOT in totem-core.
pub enum Payload {
    StateObserved(Observed<Value>),
    DomainEvent(DomainEvent),
    CommandRequested(CommandRequest),
    CommandSettled(CommandSettlement),
    AdapterLifecycle(AdapterLifecycle),
    PolicyDecision(PolicyDecision),
    AuditEntry(AuditEntry),
    // Forward compatibility: a schema this build does not know.
    Extension { schema: SchemaRef, bytes: Bytes },
}
```

#### 3.2.2 The seven families

```rust
pub struct Observed<T> {
    pub value: T,
    pub unit: Option<Unit>,          // UCUM code, e.g. "Cel", "%"
    pub source_at: Option<Timestamp>,
    pub previous: Option<T>,         // lets a subscriber compute a delta without history
    pub stale_after_ms: Option<u32>, // when to mark the value Stale if no update arrives
}

pub struct DomainEvent {
    pub name: SchemaRef,             // the occurrence schema, e.g. "button.pressed@1"
    pub data: Value,
    pub severity: Option<Severity>,  // info | warning | critical, schema-defined
}

pub struct CommandRequest {
    pub action: SchemaRef,           // the action contract, e.g. "power.set@1"
    pub input: Value,                // validated against the action schema
    pub idempotency: IdempotencyKey, // caller-generated, scoped to (thing, action)
    pub deadline: Deadline,          // mandatory; Deadline { after_ms: u32, expires_at: BusTime }; capped per risk label
    pub authority_epoch: u64,        // the Thing authority epoch this request was issued under (§3.3.4)
    pub expected_revision: Option<Revision>,
    pub preconditions: Vec<Precondition>,
    pub risk_hint: RiskClass,        // advisory only; never authorizes
}

pub struct CommandSettlement {
    pub correlation: CorrelationId,
    pub outcome: Settlement,
    pub attempts: u16,
    pub reported: Option<Value>,     // last known reported value at settle time
    pub job: Option<Path>,           // set for long-running work
    pub detail: Option<RedactedText>,
}

pub enum Settlement {
    Accepted { job: Option<Path> },
    Succeeded { reported: Option<Value> },
    Rejected { code: RejectCode },
    Failed { code: FailCode, retryable: bool },
    TimedOut,
    Superseded { by: CorrelationId },
    Cancelled,
}

pub enum AdapterLifecycle {
    Starting { generation: u64 },
    Ready { generation: u64, schemas: Vec<SchemaRef> },
    Degraded { reason: DegradedReason, retry_at: Option<Hlc> },
    Stopped { reason: StopReason },
    Failed { error: ErrorRef },      // error detail lives in the Adapter's own log
}

pub struct PolicyDecision {
    pub request: CorrelationId,
    pub principal: PrincipalId,
    pub verb: Verb,                  // emit | receive | request | invoke
    pub resource: Selector,
    pub risk: RiskClass,             // authoritative, resolved from the owner-signed risk binding
    pub effect: Decision,            // Allow | Deny | Ask
    pub rule: RuleId,
    pub obligations: Vec<Obligation>,// rate limit, notify, audit, step-up
}

pub struct AuditEntry {
    pub principal: PrincipalId,
    pub on_behalf_of: Option<PrincipalId>,
    pub action: AuditAction,         // request | emit | grant | install | approve | ...
    pub target: Path,
    pub input_hash: [u8; 32],        // never the input itself when sensitive
    pub decision: Decision,
    pub outcome: Settlement,
    pub prev_hash: Option<[u8; 32]>, // hash chain assembled by the audit sink
}
```

`StateObserved` → Observation role; `DomainEvent` → Event role; `CommandRequested` → Request role; `CommandSettled` → Settlement role; the three system families are single standard Schemas (`adapter.lifecycle@1`, `policy.decision@1`, `audit.entry@1`).

#### 3.2.3 Command semantics that matter

- **Idempotency key.** A 128-bit caller-generated value scoped to `(thing, action, key)`; the owning Adapter keeps a TTL map. A replay with the same key and the same canonical input hash returns the recorded settlement; a different input hash returns `idempotency_conflict`. This is the widely documented payment-API contract ([Stripe idempotent requests](https://docs.stripe.com/api/idempotent_requests); wire-shape prior art in the [IETF Idempotency-Key draft](https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/)).
- **Deadlines.** A deadline is mandatory on the wire. A request whose deadline has passed is cancelled and never delivered — by the bus, by any link or federation Adapter, and by the owning Adapter, each independently (RT-3-06). The bus keeps a bounded transient in-flight table keyed by correlation id. When the deadline passes with no settlement, the bus emits `TimedOut` with the original cause (PRIMITIVES invariant 6). When the table is full, new requests are rejected with `overload` — a backpressure signal, not a crash.
- **Risk is not self-declared.** `risk_hint` is advisory. The authoritative `risk` in `PolicyDecision` is resolved from the **owner-signed risk binding** for the target Thing and action (a curated standard-trait table by default). The Schema's own label is a publisher claim that can raise the result and never lower it, and an unbound action defaults to `security`; otherwise an Adapter, a publisher or an LLM could label an unlock as "comfort" (RT-2.5). The policy Adapter may escalate risk (never lower it) by time of day or by `LlmDerived` provenance.
- **Transport ack is not success.** An MQTT QoS 1 acknowledgement means the broker accepted the packet, not that the device acted ([MQTT 5.0](https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html)). `Accepted` means "the Adapter took responsibility"; `Succeeded` requires a reported state or an application-level ack.

#### 3.2.4 Effects

Effects are pure data: no closures, no futures, no handles.

```rust
pub enum Effect {
    Dispatch(Dispatch),
    Schedule(TimerSpec),
    CancelTimer(TimerKey),
    Emit(Derived),
    RequestApproval(ApprovalRequest),
    WriteSink(SinkWrite),
}

pub struct Dispatch {
    pub target: ThingId,
    pub action: SchemaRef,
    pub input: Value,
    pub idempotency: IdempotencyKey, // derived, not random
    pub deadline: Deadline,
    pub risk_hint: RiskClass,
}

pub struct Derived {
    pub target: ThingId,
    pub schema: SchemaRef,
    pub payload: Value,
    pub retention: Retention,
}

pub struct SinkWrite {
    pub sink: Selector,              // selects a Sink Adapter's route
    pub event: Derived,              // still an event; never a direct write
}
```

Two rules make Effects safe under at-least-once execution:

1. **Effect identity is derived**: `idempotency = H(flow_id || triggering_event_id || effect_index)`. A retried step produces the same key, so the target Adapter deduplicates. `effect_index` is the position in the returned vector, which is why Flow code must be order-deterministic (§3.4.2).
2. **`WriteSink` is an Event, not a syscall.** It selects a Sink Adapter's route; the Sink decides how to persist. If no Sink is present the bus drops the sink Event and emits `sink.unavailable@1` once. `RequestApproval` is likewise a request Event to the policy/approval Adapter; the reply is a new Event with the same correlation id.

| # | Invariant |
|---|---|
| P1 | The kernel never sees a typed payload; it validates bytes against the Schema registry at ingress. |
| P2 | A request Event's `correlation` is unique per attempt; retries use a new Event id with the same idempotency key. |
| P3 | A settlement Event's `cause.parent` is the request Event; `cause.correlation` is the request's correlation. |
| P4 | `risk_hint` is never used for authorization; only `PolicyDecision.risk` is. |
| P5 | A settlement is delivered at most once per correlation: the owning Adapter must not repeat it, and the bus enforces that with a settlement memo for the deadline window (RT-3-02). The bus may also emit `TimedOut` exactly once. |
| P6 | Effects are deterministic functions of `(state, event, ctx)`; the same triple yields byte-identical Effects. |
| P7 | Every Effect has a derived identity; replaying a step cannot create a second logical action. |
| P8 | A `WriteSink` Effect never names a file, table or bucket; it names a route selector. |

### 3.3 One Adapter I/O contract for push, pull and outbound

#### 3.3.1 Trait and manifest

```rust
#[async_trait]
pub trait Adapter: Send + Sync {
    fn manifest(&self) -> &AdapterManifest;

    async fn start(&mut self, ctx: AdapterCtx<'_>) -> Result<(), AdapterError>;

    /// The only input entry point. Push, pull, outbound acks and control all arrive here.
    async fn input(&mut self, input: Input<'_>) -> Result<Vec<Output>, AdapterError>;

    async fn stop(&mut self, reason: StopReason) -> Result<(), AdapterError>;
}

pub enum Input<'a> {
    Event(EventView<'a>),      // a routed event the Adapter subscribed to
    Request(RequestView<'a>),  // an action the Adapter owns
    Tick(Tick),                // only for Adapters whose manifest declares polling
    Control(Control),          // start/stop/reload/adopt/health probe from the supervisor
}

pub enum Output {
    Emit(EventDraft),          // any event, including observations and settlements
    Accept { correlation: CorrelationId, job: Option<Path> },
    Reject { correlation: CorrelationId, code: RejectCode },
    Health(Health),
}
```

An Adapter **never returns a value to another Adapter directly**. It returns `Output`s to the bus; the bus assigns `seq`, checks Grants, applies retention and routes. The same contract appears in three projections that must stay semantically identical: this in-box Rust trait, the WIT `lifecycle` exports for Tier 1 (`on-event` / `poll` / `on-request`, §5.8), and the Tier 2 wire protocol (§5.4). The stack-facing half of the contract (`Host`, `Control`, announcements) is in §4.3.

```toml
[adapter]
id = "org.example.mqtt"
version = "0.1.0"
tier = "wasm"                  # builtin | wasm | process
provides = ["transport.mqtt@1"]
emits = ["power.observed@1", "power.settled@1", "adapter.lifecycle@1"]
consumes = [{ schema = "power.set@1", paths = "/devices/**" }]

[poll]                         # omitted for pure push
interval_ms = 30000
jitter = "full"                # none | full | equal | decorrelated
max_in_flight = 1
dedupe = "value-hash"
stale_after_ms = 90000
cursor = "provider"            # none | etag | provider

[grants]
bus = [
  { emit = "/devices/**", schemas = ["*.observed@1", "*.settled@1"] },
  { receive = "/devices/**", schemas = ["*.set@1"] },
]
net = ["broker.example:8883"]
usb = []
```

#### 3.3.2 Push sources

A push Adapter owns a connection (MQTT session, ESPHome native API over TCP, a radio report stream, a webhook listener). On a message it (1) maps the transport payload to a Schema-typed value; (2) builds an `EventDraft` with `thing`, `path`, `schema`, `quality`, `observed_at`; (3) names at most a `parent` and a `correlation` — if the message directly answers a request (for example MQTT 5 correlation data), `parent` is that request; otherwise it names nothing and the bus mints a root. `trace`, `hop`, `visited`, `actor`, `kind` and the clamped trust label are derived by the bus from the authenticated emitter and the Schema, never supplied by the Adapter (§3.5.1); (4) returns `Emit`. It neither knows nor cares whether zero, one or many Flows are listening: a light turning on is worth knowing about by itself (Principle 3). ESPHome is a persistent push protocol ([native API](https://esphome.io/components/api.html)); Zigbee2MQTT's per-device debounce, throttle and optimistic modes are adapter-local concerns ([docs](https://www.zigbee2mqtt.io/guide/configuration/devices-groups.html)) — the bus sees only normalized Events.

#### 3.3.3 Pull sources

A poller differs only in where its Events originate: the supervisor (or a clock Adapter's tick route) delivers `Input::Tick`, and the poller fetches, normalizes and emits exactly what a push Adapter would.

```rust
fn next_delay(cfg: &PollConfig, st: &PollState, rng: &mut Rng) -> Duration {
    if let Some(retry_after) = st.retry_after { return retry_after; }
    let base = cfg.interval_ms as u64;
    let exp = base.saturating_mul(1u64 << st.failures.min(10));
    let hi = exp.min(cfg.max_interval_ms as u64);
    match cfg.jitter {
        Jitter::None => Duration::from_millis(hi),
        Jitter::Full => Duration::from_millis(rng.range(0..=hi)),
        Jitter::Equal => Duration::from_millis(hi / 2 + rng.range(0..=hi / 2)),
        Jitter::Decorrelated => Duration::from_millis(rng.range(base..=st.last_delay * 3).min(hi)),
    }
}
```

- **Jitter** avoids synchronized polling ([AWS, "Exponential Backoff and Jitter"](https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/)).
- **Rate limits.** On HTTP 429/503 honour `Retry-After` ([RFC 9110](https://www.rfc-editor.org/rfc/rfc9110)); on repeated failure open a circuit breaker ([CircuitBreaker](https://martinfowler.com/bliki/CircuitBreaker.html)) and emit `adapter.lifecycle@1 { Degraded }`.
- **Delta dedupe.** Keep `last_hash: BTreeMap<(ThingId, SchemaId), [u8; 16]>` over deterministic CBOR; skip emission when unchanged; emit a full baseline on first poll unless a `Latest` value exists. Make silence observable with a low-rate `liveness@1` heartbeat per Adapter, not a fake state change.
- **Cursors.** Prefer a provider cursor or `ETag`/`If-None-Match`. Cursor state is Adapter-private: memory by default, a namespaced key range when a `CommitStore` Adapter is installed. Cursor loss means a full resync — a normal, observable mode.
- **Staleness.** If no successful poll occurs within `stale_after_ms`, emit `quality: Stale`. A stale value must never look fresh.

**Equivalence test (the executable form of Principle 5).** A conformance suite feeds the same logical device through a push Adapter and a poll Adapter and asserts that the normalized Event sequence — Schema, Thing, value, quality, cause kind — is identical apart from ids and timestamps, and that a fixed Flow produces identical Effects.

#### 3.3.4 Outbound commands, Jobs and convergence

On `Input::Request` the owning Adapter: (1) validates input and preconditions; (2) checks the idempotency map — new key: claim before I/O; in flight: attach as waiter; settled: return the recorded settlement; (3) returns `Accept` immediately for asynchronous actions, then emits `CommandSettled` when the device confirms; (4) for long-running work creates a **Job Thing** under its own subtree exposing `job.state@1` (queued | running | succeeded | failed | cancelled), `job.progress@1` (0–100 plus optional stage) and `job.result@1`. A 3D print, a firmware update, a vehicle pre-conditioning request and a long LLM generation are the same shape.

**Desired/reported convergence** is not special-cased in the kernel. Paired Schemas (`power.desired@1`, `power.reported@1`) feed a generic convergence Flow:

```text
on desired or reported:
    if desired == reported: reset attempts; return
    if attempts >= max: emit convergence.given_up@1; return
    if now - last_dispatch >= backoff(attempts):
        Dispatch(action = pair(desired), input = desired,
                 idempotency = H(thing || desired_value || attempts))
```

A human request sets `desired` and bumps an `authority` field; convergence stops fighting the user after a human override — "the user's choices win", expressed as data.

| Stage | Event | Meaning |
|---|---|---|
| Transport accepted | `Accepted` | The Adapter took the request; not proof of actuation |
| Device confirmed | `Succeeded { reported }` | The device reported the target state |
| Device refused | `Rejected` / `Failed` | Typed code; `retryable` only if the action says so |
| No answer in time | `TimedOut` | Emitted by the bus or the Adapter, never both |
| Superseded | `Superseded { by }` | A newer request for the same target won |

**Thing authority and stale intent (RT-3-06).** Exactly one node is authoritative for a Thing at a time. The binding carries `authority { node, epoch, expires }`, advertised as `thing.authority@1`; every request records the epoch it was issued under, and the owning Adapter rejects a mismatch with `Rejected { Superseded }`. Three rules follow. (1) The deadline is mandatory on the wire and capped per risk label (at most 5 minutes for `security` and `safety` — *default to be tuned*); an expired request is cancelled, never delivered. (2) Only `comfort` requests may wait in an offline or edge queue; on link loss a `security` or `safety` request is settled `Rejected { Unreachable }` at once. (3) A reconnecting node re-derives authority and never resumes a queue. This is the same mechanism the migration path uses to stop two hubs writing to one Thing (§7.2); it is first-class here, not a migration note.

*(Rendered & verified: [`diagrams/08-request-settlement-sequence.svg`](./diagrams/08-request-settlement-sequence.svg))*

```mermaid
sequenceDiagram
  participant F as Flow engine Adapter
  participant B as Core bus
  participant P as Policy Adapter
  participant O as Owning Adapter
  participant D as Device
  F->>B: request Event with correlation, deadline, idempotency key
  B->>P: decide verb, resource, resolved risk, provenance
  P-->>B: policy.decision Allow
  B->>O: Input Request
  O-->>B: Accept with optional Job path
  O->>D: transport write
  D-->>O: reported state
  O-->>B: settlement Succeeded, cause.parent is the request
  B-->>F: settlement re-enters the issuing Flow once per correlation
  Note over B: no settlement before the deadline means the bus emits TimedOut
```

#### 3.3.5 Adapter invariants

| # | Invariant |
|---|---|
| A1 | Every Adapter, built-in or third-party, uses the same trait and manifest. |
| A2 | An Adapter emits Events only; it never returns a value to another Adapter. |
| A3 | Transport metadata (push/pull, broker, connection id) is never placed on the bus. |
| A4 | A poll Adapter emits the same Schema and envelope shape as a push Adapter for the same source. |
| A5 | A request is claimed by exactly one owning Adapter per Thing authority epoch; competing owners are rejected at manifest load. |
| A6 | An Adapter cannot widen a Schema's `max_retention` or emit an Ephemeral Event to a Sink/LLM Adapter. |
| A7 | Idempotency state is scoped to `(thing, action, key)` and survives Adapter restart only when a `CommitStore` Adapter is present. |
| A8 | A Job Thing is owned by the Adapter that accepted the work and is cleaned up according to the job Schema. |
| A9 | A child Adapter's Grants are a subset of its parent's (RULES.md rule 7). |
| A10 | An Adapter that overflows its egress queue is degraded or disconnected; it never blocks the bus. |
| A11 | An Adapter supplies at most `parent` and `correlation` on an emission; every other causality, time and trust field is written by the bus. A supplied value is ignored and logged. |
| A12 | An Adapter that owns a `safety` action enforces its own deadline, dead-man timer and maximum on-time with the hub unplugged, and exports its actuation counters (§3.5.5). |
| A13 | An Adapter log line is a metered `log.entry@1` Event with a per-Adapter token bucket and size cap; there is no unmetered host log call (§5.8). |
| A14 | A request whose deadline has passed, or whose authority epoch is stale, is never delivered. |

### 3.4 Flows as pure functional reducers

#### 3.4.1 The trait

```rust
pub trait Flow: Send + Sync {
    /// Canonical-CBOR serialisable; no hash-ordered collections, no NaN (see §3.4.2).
    type State: Clone + CanonicalCbor + 'static;
    const ID: FlowId;
    /// Bumped whenever the shape or meaning of State changes.
    const STATE_VERSION: u32;

    fn init(&self, cfg: &FlowConfig) -> Self::State;

    /// Called before the first step after an upgrade, with the checkpoint of an older version.
    fn migrate(&self, from_version: u32, old: CanonicalCborBytes)
        -> Result<Self::State, MigrateError>;

    fn step(&self, state: &Self::State, event: EventView<'_>, ctx: StepCtx)
        -> Step<Self::State>;

    fn timer(&self, state: &Self::State, timer: TimerView<'_>, ctx: StepCtx)
        -> Step<Self::State> { Step::unchanged(state) }
}

pub enum MigrateError {
    /// The author opted in to starting from `init` when an old checkpoint cannot be read.
    ResetOnIncompatible,
    /// Default: the Flow stays on the old code generation and raises a repair issue.
    Incompatible { from: u32, reason: &'static str },
}

pub struct StepCtx {
    pub now: BusTime,      // constructible only by the core and the engine; virtual during replay
    pub rng: Rng,          // seeded from (flow_id, event_id) — deterministic
    pub config_rev: u64,
}

pub struct Step<S> {
    pub state: S,
    pub effects: SmallVec<[Effect; 8]>,   // order is significant: it defines effect_index
}

impl<'a> EventView<'a> {
    pub fn thing(&self) -> ThingId;
    pub fn path(&self) -> &Path;
    pub fn schema(&self) -> &SchemaRef;
    pub fn cause(&self) -> &Cause;
    pub fn quality(&self) -> Quality;
    pub fn decode<T: Schema>(&self) -> Result<T, SchemaError>;
}
```

**Versioned state, not bare serialisation (XF-1.4).** A long-running Flow — a multi-day holiday timer, an energy accumulator — outlives the code that started it. Serialising an arbitrary Rust struct means that adding a field or renaming a variant silently breaks every checkpoint. Every durable Flow therefore declares `STATE_VERSION` and implements `migrate`; a checkpoint is stored as `(flow_code_hash, STATE_VERSION, canonical CBOR)`. An upgrade whose `migrate` returns `Incompatible` does not activate: the previous generation keeps running and the user sees a repair issue. `ResetOnIncompatible` is an explicit author opt-in that is shown at install, never a silent default.

No sockets, files, wall clock or thread-local randomness. A Flow that needs external data emits a request; the answer arrives as an Event. A Flow that needs an LLM splits into a pure policy step and an `llm.*` request; the model output is recorded as an Event, so replay uses the recorded answer.

#### 3.4.2 Enforcing purity, cheapest first

1. **Crate boundary.** `totem-flow-sdk` has no dependency on an async runtime, HTTP stack, filesystem or clock crate; CI fails if the graph grows one. `step` is synchronous.
2. **Trait boundary.** `step` returns Effects; the engine Adapter performs I/O. A Flow cannot name an Adapter.
3. **Sandbox boundary.** Third-party Flows compiled to WASM get exactly two host imports — `emit-effect` and `schedule-timer` — plus read-only `config`. No WASI clocks, sockets or filesystem; the engine passes `now` and `rng` in ([WASI capability model](https://wasi.dev/)).
4. **Determinism lints (XF-1.4).** `totem-flow-sdk` ships a Clippy configuration that forbids `std::collections::HashMap` and `HashSet` in Flow crates (`disallowed_types`); only ordered collections are allowed, because iterating a randomly seeded hash map to build `Vec<Effect>` shuffles `effect_index` and therefore the derived idempotency key — a duplicate physical command on replay. State and Effect payloads are canonical CBOR in the deterministic encoding of [RFC 8949 §4.2](https://www.rfc-editor.org/rfc/rfc8949#section-4.2); NaN and infinities are rejected at the SDK boundary. For third-party WASM Flows, where a lint cannot be trusted, the conformance gate runs every Flow twice with different entropy seeds and requires byte-identical transcripts ([security-model.md](./security-model.md) §7.3, Gate 4).


#### 3.4.3 Deterministic replay and time travel

```rust
pub fn replay(flow: &dyn Flow, cfg: &FlowConfig, events: &[Event], until: Hlc) -> Transcript {
    let mut state = flow.init(cfg);
    let mut clock = VirtualClock::new(events.first().map(|e| e.hlc).unwrap_or(until));
    let mut transcript = Transcript::new();

    for ev in events {
        clock.advance_to(ev.hlc);          // fires due timers first, ordered by (fire_at, key)
        let step = flow.step(&state, ev.view(), clock.ctx());
        transcript.push_all(step.effects);
        state = step.state;
    }
    clock.advance_to(until);
    while let Some(t) = clock.pop_due() {
        let step = flow.timer(&state, t.view(), clock.ctx());
        transcript.push_all(step.effects);
        state = step.state;
    }
    transcript
}
```

- **Ordering** is by `seq`, not HLC; HLC only advances the virtual clock. Ties break on `(fire_at, timer_key)`.
- **Divergence detection.** With recording enabled the engine stores a hash of the Effect transcript per `(flow_code_hash, state_version, schema_versions, engine_version, activation, seq range)`. A replay **under the same tuple** that produces a different hash emits `flow.diverged@1` with the first divergent seq — "deterministic" becomes a CI property. A replay under a different code hash or Schema major is by definition a different transcript: it yields a *difference report* for the author, never a divergence alert (XF-1.4). Continuous transcript hashing is deferred to Phase 2; Phase 0 ships `totem flow simulate --since 14d`.
- **Time-travel simulation.** A shadow driver feeds historical Events to the same reducer with a virtual clock; `Dispatch` Effects are intercepted by a stub invoker and recorded as *simulated intents*. The output is a timeline: when the Flow would have fired, what it would have requested, which requests would have been denied, and final state. Opus's `simulate(range)` and Neon's shadow dispatcher are the same `step` function, not a separate engine.
- **Budget.** Default 100,000 events and 10,000 timer firings per replay; exhaustion emits `simulation.budget_exhausted@1`, not a hang. A Flow that schedules a timer in the past is rejected at compile time.

Without an `EventSink` Adapter there is no history beyond the in-memory ring and the `Latest` map; simulation is limited to "from now" plus synthetic Events. That is a Principle 8 consequence, stated in §8.1, not hidden.

#### 3.4.4 Timers: durable versus real-time

A timer is not a core primitive; it is a request to the timer Adapter.

```rust
pub struct TimerSpec {
    pub key: TimerKey,              // stable per Flow occurrence
    pub flow: FlowId,
    pub activation: ActivationId,
    pub fire_at: BusTime,           // must be >= now + min_period(flow); default floor 1 s
    pub repeat: Option<Repeat>,     // periodic schedules are clock-rooted, see below
    pub payload: Option<Bytes>,     // small; larger state lives in the checkpoint
}
```

On firing, the timer Adapter emits `timer.fired@1` and the **bus** stamps the causality: the original `trace`, `parent` = the scheduling Event, `kind = Continuation`, a small continuation hop budget (default 4) and `chain.depth = parent.chain.depth + 1`. Two exits from the loop proof existed in the earlier draft and are now closed (RT-3-02):

- **Continuation chains are bounded.** `chain.depth` strictly increases on every continuation and is not resettable by an emitter; the bus rejects at depth 8 with `cause.continuation_exhausted@1` (*default to be tuned*). A Flow may schedule at most one timer per activation unless an external root intervened, and never in the past or below the period floor — checked at compile time and again at run time, because timers are data.
- **Periodic work is clock-rooted.** "Every 5 minutes" is a `repeat` schedule: each firing is a fresh root minted by the clock Adapter at a rate bounded by `min_period`, not a self-rescheduling continuation.
- **Flow-minted roots cost a token.** A Flow that deliberately starts a new trace spends one of a per-activation `roots_remaining` budget (default 1). "Auditable" was a log; this is a bound.

| Mode | Timer store | On restart | Guarantee |
|---|---|---|---|
| **Real-time** (no `CommitStore`) | In-memory timer wheel + monotonic clock | Timers are lost. `timer.lost@1` is emitted for timers known at graceful shutdown; after a crash the engine cannot know | At-most-once, best effort. A Flow that needs durability, **and any Flow that dispatches a `safety` action without an Adapter-enforced deadline**, refuses to activate |
| **Durable** (`CommitStore` present) | Timer table `(key, fire_at, checkpoint_ref)` in the commit store | Re-armed at boot; overdue timers fire immediately with `late_by_ms` | At-least-once from the commit onwards; `timer.fired` idempotent by `(key, chain.depth)` |

**The outbox is a synchronous commit, never a lossy sink (XF-1.2).** One atomic `CommitStore` transaction writes `{flow state, effects, next timer}`; only after the commit returns does a dispatcher publish the Effects and mark them done (the durable-execution idea: record each step, replay history, never re-run completed steps — [Temporal docs](https://docs.temporal.io/encyclopedia/durable-execution)). A crash after the commit re-dispatches from the outbox, and the derived idempotency key makes the owning Adapter deduplicate. A crash before the commit loses the step together with its trigger, so nothing half-happened. An `EventSink` is never part of this path: it may drop its oldest entries under load, which is acceptable for telemetry and fatal for "turn the irrigation valve off in 20 minutes".

**A max-on-time is not a hub timer (RT-3-05).** A Flow may schedule "off in 20 minutes", but the safety property never rests on it: the owning Adapter enforces `max_on_s` and its dead-man deadline locally, and a `safety` output boots to its declared safe state after a hub restart (§3.5.5).

#### 3.4.5 Combinators

```rust
pub fn debounce<K: Key, E: Emit>(
    key: impl Fn(&EventView) -> K, quiet_for_ms: u32, emit: impl Fn(&EventView) -> E,
) -> impl Flow;

pub fn hysteresis<T: PartialOrd>(
    low: T, high: T, min_dwell_ms: u32, emit: impl Fn(bool) -> Effect,
) -> impl Flow;

pub fn window<A: Agg>(
    kind: WindowKind,        // Tumbling | Sliding | Session
    len_ms: u32, slide_ms: u32, key: impl Fn(&EventView) -> K, agg: A,
) -> impl Flow;

pub fn join<L, R>(
    left: SchemaRef, right: SchemaRef, key: impl Fn(&EventView) -> JoinKey,
    within_ms: u32, emit: impl Fn(&EventView, &EventView) -> Effect,
) -> impl Flow;
```

- **Debounce (trailing).** State per key `{last_event, token}`; each Event replaces the token and schedules `now + quiet_for`; a stale-token firing is ignored. It runs in the Flow, not the Adapter, so it composes across sources.
- **Hysteresis.** Two thresholds plus minimum dwell — the Schmitt-trigger idea, and the first-line defence against oscillation.
- **Windowing.** Keyed by Thing and Schema; a watermark (max bus time minus allowed lateness — never a source timestamp) closes windows; late Events update the window or emit `late.arrival@1`; close emits `metric.window@1` with min/max/mean/sum/count/last.
- **Join across Things.** Hold the left side for `within_ms`; a right match emits `joined@1` with both causes; unmatched left Events expire as `join.expired@1`. Covers "door opened while alarm armed" and "car arrived while garage open".

All four are pure and replay exactly; none needs a new primitive.

#### 3.4.6 Principle 7 on one reducer

1. **Aggregate.** Observation Schemas feed reducers that emit metric Schemas. A calculated metric is a metric whose inputs are other metrics; the Flow compiler builds a dependency graph and rejects cycles at compile time ([Zabbix calculated items](https://www.zabbix.com/documentation/current/en/manual/config/items/itemtypes/calculated) as the named prior art).
2. **Control.** Request Events + settlement Events + convergence. No device type is known.
3. **Anything.** A Flow may subscribe to any Schema and emit any Schema, including requests to other Flows' control paths. Trigger→action is a two-node Flow template. An LLM is an Adapter that consumes granted Events and emits requests — another principal with Grants, not a privileged mode.

#### 3.4.7 Flow invariants

| # | Invariant |
|---|---|
| F1 | `step` is synchronous, pure and total for valid inputs; no I/O, clock read or entropy read. |
| F2 | The only outputs are `Effect` values; the only input beyond state is `EventView` + `StepCtx`. |
| F3 | Replaying the same Event sequence from the same initial state under the same `(flow_code_hash, state_version, schema_versions)` produces the same Effect transcript hash. |
| F4 | A Flow never generates a random idempotency key; Effect keys are derived, and Effect order is deterministic (ordered collections only, canonical CBOR, no NaN). |
| F5 | A timer firing carries bus-stamped causality; continuation depth strictly increases and is bounded; periodic schedules are clock-rooted. |
| F6 | A durable Flow refuses to activate without a `CommitStore` Adapter; an ephemeral Flow declares that its state and timers are lost on restart. |
| F7 | A Flow that exceeds its event, timer or root budget is quarantined and emits `flow.failed@1`; it cannot stall the bus. |
| F8 | Combinator state is bounded; window and join buffers have explicit per-key and global caps with eviction Events. |
| F9 | A Flow's Grants are checked on every emitted Effect, not only at activation. |
| F10 | A Flow definition is data, versioned and replayable; changing it creates a new activation revision. |
| F11 | Durability follows risk, not author preference: a Flow whose `Dispatch` targets a `safety` action is durable, or every such Dispatch carries a deadline the owning Adapter enforces on its own. |
| F12 | Durable state carries `STATE_VERSION`; an upgrade without a successful `migrate` (or an explicit `ResetOnIncompatible`) does not activate. |
| F13 | Watermarks, backoff and suppression windows use bus time only; no emitter-supplied timestamp is an input to any of them. |


### 3.5 Causality, priority lanes and loop dampers

This section changed most in hardening. The earlier draft's loop proof held only for honest emitters, and its physical-loop counters were kept per Flow, which made them blind to the failure that damages hardware: two well-behaved Flows, each monotone, driving one Thing (RT-3-01, RT-3-03, XF-2.5).

#### 3.5.1 The cause chain is written by the bus

```rust
/// What an emitter may supply. Nothing else.
pub struct CauseDraft {
    pub parent: Option<EventId>,            // the event this one answers or follows
    pub correlation: Option<CorrelationId>, // request/response pairing
}

/// What every delivered Event carries. Built by the bus at ingest.
pub struct Cause {
    pub trace: TraceId,                  // inherited from parent, or freshly minted for a root
    pub parent: Option<EventId>,
    pub correlation: Option<CorrelationId>,
    pub actor: PrincipalId,              // the authenticated emitter; never self-declared
    pub on_behalf_of: Option<PrincipalId>, // must resolve to a live delegated Grant
    pub provenance: Provenance,          // Human | Adapter | ExternalUntrusted | LlmDerived
    pub flow: Option<FlowId>,
    pub hop: u8,                         // decremented by the bus
    pub chain: ContinuationChain,        // { root: TraceId, depth: u8 }, incremented by the bus
    pub visited: VisitedFlows,           // bounded, computed by the bus
    pub kind: CauseKind,                 // Root | Signal | Settlement | Continuation | Cascade
    pub self_induced: Option<EventId>,   // set when a recent command to this Thing explains it
}
```

- **Emitter-supplied causality is ignored and logged.** If an Adapter could write `trace` or `visited`, it could saturate another Flow's visited set and choose which Flow is falsely suppressed — including the Flow that closes a damper on smoke. So `trace`, `hop`, `visited`, `chain`, `actor` and `kind` do not exist in the Adapter-facing draft type or in the WIT record (§5.8).
- **Provenance and trust are clamped, not claimed.** `Provenance` is inherited monotonically: `LlmDerived` or `ExternalUntrusted` anywhere in the ancestry taints the descendant. The trust label is `min(emitter claim, schema.max_trust, manifest ceiling)`; a calendar Adapter cannot stamp `Owner` ([security-model.md](./security-model.md) §6.3).
- **One clock.** `hlc` and `ingested_at` are bus time. A source timestamp is carried as untrusted metadata and is never an input to watermarks, backoff, suppression windows or timers. In the earlier draft a single Adapter stamping events 4 minutes 59 seconds ahead could freeze every aggregation window in the house and make every backoff look expired.
- `VisitedFlows` is a sorted `SmallVec<u32, 32>` plus an overflow flag; saturation **fails closed**. Because only the bus can add to it, saturation now requires a genuinely long causal path.

#### 3.5.2 Queue model and priority lanes

```rust
pub struct RouteQueue {
    pub class: DeliveryClass,
    pub lanes: [LaneQueue; 5],       // Safety, Security, Control, Telemetry, Bulk
    pub bytes_in_flight: usize,
    pub last_acked: Option<(EpochId, u64)>,
}

pub enum DeliveryClass {
    Reliable { max_inflight: u16 },  // at-least-once, ordered
    Latest { max_keys: usize },      // coalesced, one slot per (thing, schema)
}

/// Signed data in the Boot Image or the std-safety Schema pack. Not publisher-authoritative.
pub struct LaneBinding {
    pub schema: SchemaRef,
    pub lane: Lane,
    pub role: LaneRole,              // Occurrence | Settlement | Observation
    pub max_rate_hz: f32,            // per-source ingress ceiling for Observations
}
```

- **Queues are per subscriber**, so one slow dashboard cannot starve a Flow.
- **The effective lane is `max(declared, curated)` from a signed table.** A Schema's `lane = "safety"` line is a claim. Declaring it is a capability (`provides.safety_lane`) that Gate 2 treats as a widening needing user approval, exactly like a new host. Otherwise any vendor Schema could buy itself a non-droppable lane (RT-3-04).
- **Safety interlocks get strict priority with reserved slots.** The Safety lane is never evicted by lower lanes. A 10 Hz sensor fanning out to 50 routes is 500 telemetry deliveries a second; one smoke Event must not sit behind them. Aging prevents telemetry starvation.
- **Per-source, edge-preserving rate limiting replaces "safety bypasses everything".** The earlier rule exempted every `safety.*` Event from suppression and coalescing, so a smoke sensor with a failing battery chattering at 50 Hz could fill the reserved lane and starve a *real* alarm from another sensor. The rule now distinguishes by role:
  - a safety **occurrence** or **settlement**, and the **first transition into an alarm state** from any source, is delivered immediately with zero added delay and is never coalesced or suppressed;
  - repeated identical or chattering **observations** from one source are coalesced to that Schema's signed `max_rate_hz`;
  - each source has its own token bucket and a bounded share of the lane, so one source cannot consume another's reserved capacity.
- **Global byte budget.** Large payloads never travel on the bus: a camera frame is a short-lived stream handle checked against the grant epoch (PRIMITIVES invariant 10).
- **Producer admission.** Over-rate telemetry is coalesced; over-rate control is rejected with `rate_limited`; an over-rate safety *source* is quarantined and its Adapter degraded.

#### 3.5.3 Overflow policies

| Class | When the queue is full |
|---|---|
| **Reliable / exact** | No silent drop. Mark the subscription `overflow`, stop delivery, close with `resync_required` and `last_acked`. The client resumes from its cursor or receives a snapshot. |
| **Latest / coalesced** | Replace the slot for `(thing, schema)`. At `max_keys`, evict by lane weight (telemetry first, `safety` and `security` entries pinned) and increment `evicted_total`. Never block, never grow unbounded. |
| **Safety lane** | Reserved capacity with per-source shares. A source exceeding its signed ingress rate is **quarantined on its own**: its Schema is coalesced to the latest value, its Adapter is marked degraded and `bus.safety_source_quarantined@1` is raised at high priority. Lower lanes are shed only when *distinct* sources fill the lane. If it still fills, emit `bus.critical_overflow@1` and rely on each Adapter's local fail-safe (the smoke Adapter's own siren). The thing that floods never chooses who is thrown overboard. |

Backpressure to sources: a pull Adapter skips polls; a push Adapter over TCP/WebSocket gets transport backpressure; a broker-mediated source buffers within budget and drops by class or disconnects and resumes with the provider's session; a slow Adapter is isolated by a circuit breaker and never backpressures the bus.

#### 3.5.4 Software loop prevention (provable, for all emitters)

The graph is cyclic and many-to-many: Flow A → Adapter X → Flow B → Flow A is legal and common. Before delivery the bus enforces:

1. **Visited check.** If the receiving Flow is in `cause.visited` and `kind` is not `Settlement` or `Continuation`, suppress and increment `flow.loop_suppressed_total{flow}`.
2. **Hop ceiling.** Every emission gets `hop = parent.hop - 1`; at zero the bus rejects with `cause.hop_exhausted@1`. Default 16, hard maximum 64, configurable per Grant.
3. **Continuation ceiling.** `chain.depth` increases by one on every continuation and is rejected above 8 (§3.4.4).
4. **Trace fingerprint registry.** A transient `TraceState` per trace: a bounded set of `(flow, thing, schema)` fingerprints sized at trace creation, TTL 5 minutes (*defaults to be tuned*). A repeated fingerprint in the same trace is suppressed. Root creation is charged to the producing Adapter's Grant, with a cap on live traces per Adapter (default 256), so no Adapter can evict another's state by flooding roots. If a trace is evicted while its visited set is non-empty the bus emits `trace.untracked@1` and **denies** further delivery on that trace: eviction fails closed.
5. **Settlement memo.** The bus keeps `(flow, correlation) -> delivered` for the request's deadline window. A second settlement for the same correlation is suppressed and counted, whatever the owning Adapter does.

Why this is now a proof and not a courtesy: `hop` strictly decreases and `chain.depth` strictly increases on every emission, both are written only by the bus, and neither can be reset by an emitter; `visited` grows monotonically along each causal path; for a diamond the per-trace fingerprint set is the union across paths; and a Flow can mint only a budgeted number of new roots per activation. Therefore any software cycle revisits a Flow or fingerprint (suppressed), exhausts a depth (rejected), or runs out of root tokens (rejected). The cost: a Flow that legitimately acts twice on the same Thing and Schema within one trace is suppressed and must spend a root token with a recorded reason.

**Settlement exception.** A Flow must see the result of its own command, so a `Settlement` may re-enter the issuing Flow once per correlation, enforced by the memo. Anything derived from it inherits the visited set, so a second trip is suppressed.

#### 3.5.5 Physical feedback loops: dampers keyed to the Thing

A Flow turns on a light; a lux sensor sees it; a Flow turns it off; repeat. The sensor Event is a **new root** with a new trace: **physical feedback cannot be proven impossible from inside the software, because the physical world erases the cause id.** It can only be damped, and the damper must be keyed to what gets damaged — the Thing — not to who asked.

*The attack that reshaped this section.* Flow F1 (owner): heater on when temperature is below 19 °C. Flow F2 (agent, separately approved): heater off when whole-home power exceeds a limit. Their bands overlap. Every sensor reading is a new root, so no trace check engages. A per-`(Flow, Thing)` suppression window marks the echo as self-induced only for the Flow that caused it. A per-Flow reversal counter reads zero and zero, because F1 only ever commands *on* and F2 only ever *off*. Rate limits were per Grant, so the relay cycled at the *sum* of two legal budgets. Every counter the earlier draft had was blind.

*(Rendered & verified: [`diagrams/09-physical-loop-dampers-safety-lane.svg`](./diagrams/09-physical-loop-dampers-safety-lane.svg))*

```mermaid
flowchart TD
  REQ["Request Event for Thing T<br/>from any Flow, agent or human"] --> DL{"Deadline still valid and<br/>authority epoch current?"}
  DL -- "no" --> CAN["Cancel - never deliver<br/>settle Rejected"]
  DL -- "yes" --> PEP{"Enforcement point:<br/>Grant, owner safety ceiling,<br/>session taint"}
  PEP -- "deny" --> DEN["Settle Denied<br/>audit Event"]
  PEP -- "allow" --> LED{"Thing actuation ledger:<br/>within T's transition budget,<br/>min on-time and min off-time?"}
  LED -- "no" --> RL["Settle Denied RateLimited<br/>rule ThingBudget"]
  LED -- "yes" --> OWN["Owning Adapter<br/>own counter, max on-time,<br/>dead-man deadline"]
  OWN --> PHY["Physical world"]
  PHY --> OBS["Observation on T or on a coupled Thing<br/>arrives as a NEW root trace"]
  OBS --> SW{"Inside the per-Thing<br/>settle window?"}
  SW -- "yes" --> SI["Stamp self_induced with the command id<br/>visible to ALL subscribers"]
  SW -- "no" --> ZONE{"Zone damper:<br/>reversals across coupled Things<br/>above threshold?"}
  SI --> ZONE
  ZONE -- "no" --> ROUTE["Route normally by lane"]
  ZONE -- "yes, comfort Flow" --> SUSP["Suspend with timed auto re-arm<br/>flow.oscillation_tripped"]
  ZONE -- "yes, safety or security Flow" --> DEG["Degrade, never disable:<br/>clamp rate, stretch dwell<br/>flow.oscillation_degraded"]
  SAF["Safety-lane source"] --> EDGE{"First transition into<br/>an alarm state?"}
  EDGE -- "yes" --> NOW["Deliver immediately<br/>zero added delay"]
  EDGE -- "no, repeated or chattering" --> COAL["Coalesce to signed max rate<br/>per-source token bucket"]
```

Five dampers, in the order a request and its echo meet them:

1. **Hysteresis and minimum dwell in the Flow** — cheapest, most effective, and the author's job (§3.4.5).
2. **Thing-scoped actuation ledger (core, transient).** `ActuationLedger { thing: ThingId, transitions: Ring<(BusTime, SchemaRef)>, held_since: Option<BusTime> }`, consulted on the same generic grant-condition path as every other limit and keyed by **`ThingId` only**. The budget for a Thing is the owner's budget for that Thing; two Grants never add. Exceeding it settles `Denied { RateLimited }` with `rule = ThingBudget`, so the Flow sees a settlement, not silence. The ledger holds safety envelopes that are properties of the Thing: transitions per window, minimum on-time, minimum off-time, maximum on-time.
3. **Per-Thing settle window.** The window is keyed `(ThingId, SchemaId)`, and an observation inside it is stamped `self_induced = Some(command id)` **for every subscriber**. Any Flow can now tell "something in this system moved it" from "the world moved it", which is all hysteresis needs. The stamp also carries the command's privacy and trust labels across the physical echo, which closes one laundering path for the agent firewall.
4. **Zone-scoped oscillation detection (an in-box Adapter).** Physical coupling crosses Things: light → lux sensor, heater → temperature sensor. The `loop.damper` Adapter counts reversals across Things in the same spatial container (the `located_in` relation) and across pairs it observes to be coupled (a command on T followed, repeatedly, by a change on S inside the settle window). It needs relations, so it is an Adapter, not core.
5. **Degrade, do not disable.** A breaker that suspends a Flow until a human re-arms it turns any noisy sensor — or passing headlights on a lux sensor — into a denial-of-service switch for the household's security and heating automations. So: a `comfort` Flow that trips is suspended with a timed, exponentially backed-off automatic re-arm and `flow.oscillation_tripped@1`; a Flow that touches `safety` or `security` is **never fully suspended** — its rate is clamped and its dwell stretched, with a high-priority `flow.oscillation_degraded@1`.

**The durable line of defence is the owning Adapter, not the hub (RT-3-05).** The ledger is transient core state and resets on restart; making it durable would be storage by the back door (§8.1). So an Adapter that owns a `safety` action carries its own obligations:

```toml
# Adapter manifest: required for any Schema action whose bound risk includes `safety`.
[interlock]
kind = "hardware"          # hardware | local-adapter | none ("none" fails manifest validation)
max_on_s = 1200            # enforced by the Adapter or the device, with the hub unplugged
dead_man_ms = 30000        # command must be renewed, or the output goes to its safe state
fail_mode = "fail_safe"    # fail_secure | fail_safe ; fail_last is illegal above comfort
```

- The Adapter exports `actuation-state` (its own transition counter, on-time and last transition), so its counter survives the hub and survives a storage-less install.
- **A `safety` output has no remembered state across a hub restart: it boots to its Schema's declared safe state until a live Flow or a human commands it again.** One line, no storage, and it converts the worst case from "heater stuck on with its off-timer lost in a crash" to "house uncomfortably cold".
- A cloud-only controller has no relay on this LAN and cannot honestly declare an interlock. It can still be installed, but its actions are bound to `safety` with `interlock = none`, so unattended and agent requests are denied and the UI says why.

The guarantee is "no unbounded oscillation, and no stuck-on output", not "no oscillation". Every suppression, clamp and trip is an observable Event.

#### 3.5.6 Causality invariants

| # | Invariant |
|---|---|
| C1 | Every Event except a root has a `cause.parent`. The bus binds `actor` to the authenticated emitter and derives `provenance`; an emitter supplies only `parent` and `correlation`. |
| C2 | `trace` is stable across a causal tree; `correlation` is stable across a request/response exchange. Both are assigned by the bus. |
| C3 | `hop` strictly decreases on every emission and `chain.depth` strictly increases on every continuation; neither is resettable by an emitter. |
| C4 | `visited` is monotone along a path and bounded; saturation fails closed. |
| C5 | A Flow in `visited` is not delivered an Event unless it is a `Settlement` (once per correlation, enforced by the bus memo) or a `Continuation` within the depth ceiling. |
| C6 | The per-trace fingerprint set suppresses repeated `(flow, thing, schema)` before delivery; eviction of a live trace denies further delivery on it. |
| C7 | Reliable overflow never silently drops; Latest overflow always counts drops and is observable. |
| C8 | Safety-lane Events are never evicted by lower lanes; each Schema has a signed ingress rate, and exceeding it quarantines that source instead of shedding other lanes. |
| C9 | A slow subscriber is disconnected, not allowed to block the bus. |
| C10 | Every suppression, clamp, trip and drop emits a rate-limited diagnostic Event with a counter. |
| C11 | Safety occurrences, settlements and first alarm edges bypass suppression and coalescing. Repeated safety observations from one source are coalesced to the signed rate and are never exempt from the Thing ledger. |
| C12 | Every actuation passes the Thing-scoped ledger; budgets are per Thing and do not add across Grants. |
| C13 | A causality, time or trust field supplied by an emitter is ignored and logged. |
| C14 | The oscillation damper never fully suspends a Flow that touches `safety` or `security`; it degrades and alerts. |

### 3.6 What the "stateless" core holds anyway

| Transient state | Why it exists | Bounded? | Durable? |
|---|---|---|---|
| Per-route queues | Fan-out and backpressure | Yes, per lane, per source and bytes | No |
| `Latest` map | Retained Schemas; new-subscriber snapshot | Yes, keys and bytes; lane-weighted eviction | No |
| In-flight request table and settlement memo | Deadlines and correlation | Yes | No |
| Trace registry | Loop prevention | Yes, TTL and per-Adapter caps | No |
| Thing actuation ledger and settle windows | Per-Thing damping | Yes, a fixed ring per actuated Thing | No (the durable counter is in the owning Adapter) |
| Compiled grant cache and `grant_epoch` | Fail-closed enforcement, instant revocation | Yes | No in core; persisted by a `CommitStore` when one is installed |
| Clock state (`Synced` or `Unsynced`) | Time-bounded decisions on boards without a battery-backed clock | One value | No |
| Timer wheel | Real-time scheduling | Yes, per Flow | No |
| Schema registry and signed lane/risk tables | Validate payloads, classify lanes | Yes, installed Schemas | No (read from the Boot Image) |

None of this is durable knowledge about the home and none survives a restart. "Knows nothing" is read as **"stores nothing durably, holds no remote-account state and links no secret type"**, consistent with PRIMITIVES.md (retained map in bus memory; compiled grant cache in core).

**`grant_epoch`: revocation in milliseconds (XF-2.3).** The core keeps one monotonic `grant_epoch: u64`. Revoking a Grant or a principal increments it, and the enforcement point compares it synchronously on every request and on every frame of an active stream. A token that is still inside its TTL is dead the moment the epoch moves. Runtime Grants and tokens are bound to `(bus epoch, grant_epoch)`, so on a storage-less hub a restart starts a new bus epoch and voids every runtime Grant: a reboot can never resurrect a revoked token. With a `CommitStore` the epoch and the revocation list persist and the same guarantee holds across restarts without re-asking the household.

**Clock state on boards without a battery-backed clock (XF-2.3).** A Raspberry Pi 4 has no built-in battery-backed real-time clock (*inferred from its published [specifications](https://www.raspberrypi.com/products/raspberry-pi-4-model-b/specifications/), which list none*); after a power cut with no network it boots in the past. The bus therefore starts `Unsynced` and emits `clock.unsynced@1` loudly until an authenticated time source answers ([NTS, RFC 8915](https://www.rfc-editor.org/rfc/rfc8915)) or, with a `CommitStore`, until the wall clock passes the persisted high-water mark. While `Unsynced`: the wall clock is never allowed below the persisted high-water mark; a Grant with an expiry is treated as **expired** (fail closed), not as valid; trust-metadata freshness cannot be established, so new installs are blocked; and durations use the monotonic clock only.

Five tensions follow, each with a reconciliation and a residual question carried to §8.1:

| Tension | Reconciliation |
|---|---|
| **1. A monotonic `seq` implies a log** | `seq` is monotonic within an epoch. With a `CommitStore`, `next_seq` persists and the sequence continues; without one, restart begins a new epoch at zero and every cursor gets `resync_required` plus a snapshot. A single spine needs every change to be an Event, not an infinite log. |
| **2. Retained values, ledgers and the grant epoch are knowledge** | All are bounded, in-memory and cleared on restart; Ephemeral Schemas never enter the `Latest` map. If even that is unacceptable, the map moves into a built-in state-cache Adapter at the cost of one route hop (§4.9, §8.1). |
| **3. Audit versus no storage** | **A** ship a removable rolling audit store by default — *recommended*; it uses Principle 8's own wording. **B** a bounded in-memory hash chain in core — rejected (core-owned storage, false sense of audit). **C** no audit without storage and a loud `audit.unavailable@1` — the `realtime` behaviour; the UI shows "audit retention: none" permanently. |
| **4. Durable Flows and timers** | Flows declare `durability: ephemeral \| recoverable \| durable`; a durable Flow refuses to activate without a `CommitStore` and says why. |
| **5. Views versus history** | The view API advertises `history: available \| unavailable`; no view silently invents history. |

Credentials: Events carry opaque `secret-ref@1` handles, never material; the vault and broker are separate processes and no crate that names a secret type is linked into `totemd` (§5.7). **Recommended reconciliation:** epoch-scoped `seq`; Schema-scoped retention; transient core state with hard caps; two removable persistence contracts; durability declared per Flow; and a boot Event `system.retention@1` stating exactly what is persisted and what is not — the honest contract with the user.

---


## 4. Everything is an Adapter (Principles 1, 2, 6, 8)

RULES.md fixes six primitives, so this section adds no seventh: a "trait" is a **Schema**, a "slot" is a typed sub-address on a Thing (`ThingId` plus a slot name, rendered as a Path segment), and a **Thing** is a stable id with Paths and Schema bindings — a view, never a core struct.

### 4.1 Precedents: what to keep and what to change

| Precedent | What it does (in our words) | Keep | Change |
|---|---|---|---|
| Home Assistant config entry | One set-up instance of an integration (one bridge, one account); separates immutable data, user options, repeatable sub-entries and non-stored runtime data ([config entries](https://contributors.home-assistant.io/core/integrations/config-entries/)) | A connection object owns a subtree | Make the subtree a real runtime parent/child relation with Grants, not a registry field. Its device registry's "via" link is a fact, not an ownership relation; and its state is lossy at restart unless an integration opts into periodic state dumps ([entity lifecycle](https://contributors.home-assistant.io/core/entities/lifecycle/)) — it cannot boot its *identity* without storage. That is the gap this design closes |
| openHAB bridge | A bridge is a Thing that gives access to other Things, with a status lifecycle including a bridge-offline detail and a distinct "unknown" ([Things](https://www.openhab.org/docs/concepts/things.html)) | Bridge as a Thing; parent-offline cascade | Replace the flat status enum with reachability × freshness; never delete children on parent loss |
| Matter | Node → Endpoints → Clusters of attributes, commands and events; device types live in a separate library ([data model](https://handbook.buildwithmatter.com/how-it-works/data-model)) | Composition; types-as-data outside the core | Types are signed Schema packages loaded as data |
| Homey | A device is a set of named capabilities, reusable via dotted sub-capabilities ([capabilities](https://apps.developer.homey.app/the-basics/devices/capabilities)) | The strongest argument for **slots**: one Schema, many named positions | Slots are Paths, so they inherit routing, Grants and audit for free |
| Scrypted / ioBroker | Interfaces plus mixins; slow-changing objects vs fast states; one OS process per adapter instance ([Scrypted](https://github.com/koush/scrypted), [ioBroker objects](https://iobroker.github.io/dev-docs/concepts/01-objects)) | Composition over subclassing; process isolation | — |
| Zigbee2MQTT external converters | Leaf converters loaded and saved/removed at runtime; external JavaScript disabled by default for new installs since 2.11 because it runs in the main process ([external converters](https://www.zigbee2mqtt.io/advanced/more/external_converters.html)) | Leaf reload without restarting the stack | External leaves never share the core's address space or privileges |
| OpenCode | Built-ins register through the same internal extension registry; a supervisor retains the previous generation on a failed load; activation gates startup (`packages/core/src/plugin/` in <https://github.com/anomalyco/opencode>) | One contract, one supervisor, generations | Same, plus attenuation and a storage-free core |
| WASI / brokered authorization | No ambient authority ([WASI](https://wasi.dev/)); a durable broker holds the upstream grant and gives short-lived, sender-constrained tokens with lifetime not above 300 s ([IETF draft](https://www.ietf.org/archive/id/draft-sweeney-oauth-brokered-authorization-00.html)) | Capability-only authority | Apply at every stack edge, including local radios |
| Recorder on the hot path | A recorder that commits roughly every 5 s and purges after 10 days by default warns of SD-card wear and latency ([recorder](https://www.home-assistant.io/integrations/recorder/)); SQLite WAL allows many readers and one writer ([WAL](https://www.sqlite.org/wal.html)) | History as an optional subscriber | Storage is a subscriber with its own queue and single writer, never a synchronous step in delivery |
| In-process trust | "Code that runs inside Home Assistant is trusted fully"; path checks "are a check those features call, not a sandbox" ([security model](https://contributors.home-assistant.io/security/how-it-works/)) | — | Any compatibility bridge hosts each Python integration in its own process |

### 4.2 Two namespaces: who supervises whom, and where a Thing is mounted

The earlier draft said "the Adapter tree is the Path tree — one tree, two readings". The cross-family critique showed that this cannot hold (XF-1.1), for three structural reasons:

1. **Fusion is a DAG, not a tree.** A cloud vehicle Adapter and a local OBD-II Adapter both bind slots on the same vehicle. One Thing, two owners, two different supervision parents.
2. **Prefix attenuation fails on the first example.** If a child's authority must be a string-prefix of its parent's supervision path, then `/adapters/hue-bridge-1` is not a prefix of `/house/hall/light/ceiling`. Either every parent gets a root grant, which destroys least privilege, or supervision and addressing are separate things.
3. **Location-encoded permanent ids rot.** Moving a smart plug from the hall to the bedroom either breaks every Flow, Grant, overlay and history query, or leaves the "permanent" name lying about where the device is.

So this design keeps two namespaces and one identity, exactly as PRIMITIVES.md invariant 1 already decides:

| Concept | What it is | Changes when | Used for |
|---|---|---|---|
| **`ThingId`** | Immutable 128-bit id (ULID class) plus a generation counter | Never. New hardware mints a new id unless the owner migrates the old one | Events, Routes, Grants, overlays, history, ledgers |
| **Mount Path** | A mutable, human-readable address of a Thing; a Thing may have several | A rename or a move (`path.moved@1`) | People, agents, selectors, UI |
| **Slot** | A typed sub-address on a Thing: `(ThingId, slot name)` bound to a Schema and an owning Adapter | A binding is announced or retired | Multi-Adapter fusion, per-slot Grants |
| **Supervision path** | The name of an Adapter instance under `/adapters/`; the tree is defined by each Adapter's `parent` field | An Adapter is installed, re-parented or removed | Start order, availability cascade, authority attenuation |

```text
Supervision tree (who starts whom; authority flows down)
/adapters/host                          host node (OS, clock)
├── /adapters/serial0                   transport.serial broker (Tier 2, owns the tty)
│   └── /adapters/zigbee0               coordinator sidecar (frames, pairing; keys sealed)
│       └── /adapters/zb-ceiling        device Adapter (clusters -> slots)
├── /adapters/philips                   account Adapter (upstream grant held by the broker)
│   └── /adapters/hue-bridge-1          bridge Adapter (one bridge on the LAN)
├── /adapters/vehicle-account           cloud account Adapter (one grant, many vehicles)
│   ├── /adapters/vehicle-a             per-vehicle child
│   └── /adapters/vehicle-b
├── /adapters/obd                       local OBD-II Adapter (CAN frames)
├── /adapters/ha-bridge                 HA bridge Adapter (supervises workers)
├── /adapters/registry                  in-box projection Adapter (things, aliases, overlays)
├── /adapters/storage-rolling           EventSink Adapter (optional)
└── /adapters/config-store              CommitStore Adapter (optional)

Thing mounts (addresses; mutable; each resolves to one ThingId)
/house/hall/light/ceiling    -> thing 01J…A   slots: power, dimmer   (owner: zb-ceiling)
/house/hall/light/desk       -> thing 01J…B   slots: power, color    (owner: hue-bridge-1)
/vehicles/<vin-a>            -> thing 01J…C   slots: battery, location, cabin, lock (owner: vehicle-a)
                                              slot:  diagnostics                    (owner: obd)
/places/main/weather         -> thing 01J…D
/flows/hall-motion-light     -> thing 01J…E   a Flow instance is a Thing
```

1. **Ownership is a slot binding, not a path prefix.** To announce a binding an Adapter must hold a Grant whose scope covers that Thing or the mount subtree it is announcing into (§4.4). There is no separate ownership database, and no Adapter owns "everything under my name".
2. **A Thing is a view over bindings**, so the vehicle can be served by two Adapters at once without a "merge" operation; the binding graph is a DAG.
3. **A move is an Event, not a migration.** Re-mounting a Thing changes one Path and nothing that pins to `ThingId`.
4. **Adapters and Flows are addressable Things**, which makes "everything is an Adapter" observable and grantable rather than a slogan.

*(Rendered & verified: [`diagrams/03-nested-adapters-stateless-core.svg`](./diagrams/03-nested-adapters-stateless-core.svg))*

```mermaid
flowchart TB
  subgraph SUPV["Supervision tree - who starts whom, authority narrows downward"]
    ACC["Vendor account Adapter<br/>upstream grant held by auth.broker"]
    BR["Bridge Adapter"]
    SER["transport.serial broker<br/>Tier 2, owns the tty"]
    CO["Coordinator sidecar<br/>Tier 2, keys sealed"]
    DV["Device Adapter<br/>Tier 1"]
    VA["Vehicle account Adapter"]
    VC["Per-vehicle child Adapter"]
    OB["OBD-II Adapter"]
    ACC --> BR
    SER --> CO
    CO --> DV
    VA --> VC
  end
  subgraph CORE["Stateless core - RAM only"]
    K["Path index, Schema registry,<br/>grant check and grant epoch,<br/>bus, supervisor"]
  end
  subgraph MNT["Thing mounts - mutable addresses onto immutable ThingIds"]
    T1["ThingId A<br/>mounted at /house/hall/light/ceiling"]
    T2["ThingId B<br/>mounted at /house/hall/light/desk"]
    T3["ThingId C<br/>mounted at /vehicles/vin-a"]
  end
  subgraph OPT["Optional removable persistence Adapters"]
    ES["EventSink<br/>async, bounded, drop-oldest"]
    CS["CommitStore<br/>sync, atomic, own writer thread"]
  end
  DV -- "binds slots power, dimmer" --> T1
  BR -- "binds slots power, color" --> T2
  VC -- "binds slots battery, lock" --> T3
  OB -- "binds slot diagnostics" --> T3
  SUPV -- "announce, emit, request" --> K
  K -- "route Events" --> MNT
  K -. "route copy, never on the hot path" .-> ES
  K -. "request and settle: commit, then act" .-> CS
```

### 4.3 The stack-facing contract

```rust
// totem-core: one contract for every Adapter, built-in or not.
// No device nouns, no storage, no protocol knowledge.

pub struct AdapterRef {
    pub path: Path,          // where the Adapter is mounted
    pub incarnation: u64,    // this running instance
}

pub struct AdapterManifest {
    pub path: Path,
    pub package: PackageRef,           // name + exact version + digest
    pub runtime: Runtime,              // packaging, NOT privilege
    pub parent: Option<Path>,          // desired position in the stack
    pub provides: Vec<SchemaRef>,      // schema packages this Adapter serves
    pub requires: Vec<GrantRequest>,   // least authority it asks for
    pub reload: ReloadPolicy,          // Leaf | Subtree | AdoptChildren
    pub exclusivity: TransportExclusivity, // Exclusive | Multiplexed; decides which reload policies are legal (§4.6)
    pub children: Vec<ChildDecl>,      // (id, digest, grant template); spawns outside it fail closed (§4.4)
    pub identity: Vec<IdentityClaim>,  // external keys it will announce
    pub retention: Vec<RetentionHint>, // advice to sinks, never enforced by core
}

pub enum Runtime { InProcess, Wasm, Process, Remote } // tiers, not ranks

/// The only way an Adapter touches the world. Every method is grant-checked
/// and emits an Event; there is no second, "internal" host.
#[async_trait::async_trait]
pub trait Host: Send + Sync {
    fn grant(&self) -> &EffectiveGrant;
    async fn announce(&self, a: Announcement) -> Result<(), HostError>;
    async fn emit(&self, e: EventDraft) -> Result<(), HostError>;   // causality is stamped by the bus
    async fn request(&self, req: Request) -> Result<Reply, HostError>;
    async fn subscribe(&self, r: Route) -> Result<Subscription, HostError>;
    async fn open_stream(&self, s: StreamSpec) -> Result<StreamHandle, HostError>;
    /// Brokered call: the Adapter names a typed operation and instance and never receives a token (§4.4).
    async fn brokered_call(&self, call: BrokeredCall) -> Result<BrokerReply, HostError>;
    fn clock(&self) -> BusTime;
}
```

The research tracks sketched the Adapter trait three ways; they are one contract seen from three sides, and this synthesis keeps the single-entry-point form of §3.3.1 as canonical:

| Concern | I/O view (§3.3.1) | Stack view | Tier 0/Tier 1 view (§5.2, §5.8) |
|---|---|---|---|
| Start | `start(ctx)` | `start(host) -> Vec<Announcement>`, idempotent re-announce | `activate(host, cfg)` / WIT `activate` |
| Routed Event | `input(Input::Event)` | `handle(ev, host)` | `on_event` / WIT `on-event` |
| Owned request | `input(Input::Request)` | `handle` with a request Event | `on_request` / WIT `on-request` |
| Pull tick | `input(Input::Tick)` | (clock route) | `poll(now_ms)` / WIT `poll` |
| Lifecycle | `input(Input::Control)` | `control(Describe \| Adopt \| Drain \| Retire)` | `health`, `deactivate` |
| Stop | `stop(reason)` | `stop(mode)` | `deactivate` |

Requirement carried from every view: `start` **must be idempotent** — a restarted Adapter re-announces, it does not recreate. `Runtime::InProcess` is a packaging choice for code the project ships and reviews; contract, manifest, Grants, emission and supervision are identical for every tier.

### 4.4 Monotone attenuation over explicit scopes

Grants are the only authority mechanism (RULES.md rule 7). Three decisions make attenuation meaningful and cheap.

**(a) A deliberately small grant language, over identities and mounts.** No regex and no arbitrary globs at first. A scope is an explicit set of Things, or a mount subtree at a segment boundary; Schemas are whole `name@major` identifiers; verbs are a closed set. Containment is set inclusion plus a prefix check — decidable in time proportional to path depth. (Manifest examples write `/devices/**` for `Subtree("/devices")`; Schema wildcards such as `*.observed@1` are *not* yet in this language — see §8.2.)

```rust
pub enum Verb { Read, Subscribe, Emit, Request, Manage }
pub enum Effect { Allow, Ask, Deny }          // rank: Allow < Ask < Deny

pub enum Scope {
    Things(BTreeSet<ThingId>),   // explicit identities; survives every rename and move
    Subtree(Path),               // a mount subtree at a '/' boundary
    Exact(Path),
}

pub struct Grant {
    pub principal: PrincipalId,  // an Adapter, a user, an agent, a Flow, a node
    pub verbs: BTreeSet<Verb>,
    pub scope: Scope,
    pub schemas: BTreeSet<SchemaRef>,
    pub effect: Effect,
    pub expires: Option<BusTime>,
    pub limits: Limits,          // per-Grant fairness: rate, bytes, concurrency, numeric bounds
    pub epoch: u64,              // the grant_epoch it was issued under (§3.6)
}

pub enum Escalation { Scope, Verb, Schema, Effect, Expiry, Limit, UndeclaredChildGrant }

/// Returns the narrowed grant, or the exact reason the request is broader
/// than the parent. Never silently widens. Note what is NOT compared:
/// the parent's supervision path.
pub fn attenuate(parent: &Grant, requested: &Grant) -> Result<Grant, Escalation> {
    if !parent.scope.covers(&requested.scope) { return Err(Escalation::Scope); }
    if !requested.verbs.is_subset(&parent.verbs) { return Err(Escalation::Verb); }
    if !requested.schemas.is_subset(&parent.schemas) { return Err(Escalation::Schema); }
    if requested.effect.rank() < parent.effect.rank() { return Err(Escalation::Effect); }
    if !expiry_within(parent.expires, requested.expires) { return Err(Escalation::Expiry); }
    if !requested.limits.narrower_than(&parent.limits) { return Err(Escalation::Limit); }
    Ok(requested.clone())
}

/// Effective authority is the meet of the whole supervision chain. The meet can
/// be empty (disjoint scopes); then the Adapter cannot start.
pub fn effective(chain: &[Grant]) -> Option<Grant> { chain.iter().cloned().reduce(meet) }
```

`Scope::covers` is `Things ⊆ Things`, `Subtree` prefix-of `Subtree`/`Exact`, and `Subtree` covers a `Things` set when every member is currently mounted inside it. The bridge Adapter at `/adapters/hue-bridge-1` holds `Subtree("/house/hall")` for three Schemas; its relationship to its lights is that Grant, not the spelling of its own name.

**(b) Enforcement at the only door, and child authority declared in advance (RT F-2).** The supervisor computes `effective()` once per incarnation, caches it and invalidates on any stack change or `grant_epoch` change. Every `Host` method checks it before routing. Attenuation alone only proves a child is no broader than its parent *at run time*, which is exactly why no publish-time gate could see a parent update that started handing its children a lock scope instead of a charging scope. So children are declared statically:

```toml
# In the parent's manifest. A spawn whose effective grant differs from the template fails closed.
[[children]]
id = "org.example.vehicle.child"
digest = "blake3:<content-hash>"          # always pinned by digest, never a bare count
grant_template = { verbs = ["read", "request"], schemas = ["std.energy.battery@1", "std.charge@1"], scope = "one-instance" }
max_instances = 8
```

The capability fingerprint the user approves becomes a **closure fingerprint**: a Merkle root over the Adapter's own imports, Grants and limits plus, recursively, each declared child's `(id, digest, grant_template)`. A parent version that re-scopes its children therefore has a different fingerprint and needs re-approval ([security-model.md](./security-model.md) §7.3, Gate 2).

**(c) Credentials attenuate as well, and never as a bearer token.** Authority over a *connection* must not imply authority over the *credential*. The broker Adapter is the durable holder of the upstream grant. A per-vehicle child holds an opaque `DelegationId` that the broker resolves on its own side to the parent's grant and to the child's supervisor-attested identity; the child names a typed operation and its own instance, and the broker builds and sends the request. A child never holds a refresh token, an account-wide token, or a copyable delegation token ([security-model.md](./security-model.md) §3.5).

| Stack | Parent holds | Child may hold | Child can never hold |
|---|---|---|---|
| Vendor account → bridge → light | Account authority at the broker; egress to the vendor API ([Hue API v2](https://developers.meethue.com/develop/hue-api-v2/)) | Bridge: `Read`/`Request` on the Things it announced; light: `Emit` and `Request` on its own slots | Another bridge's Things; the refresh token; account admin; another vendor host |
| Serial broker → coordinator → device | The tty itself (broker only); a byte pipe (coordinator) | Coordinator: `Emit` on its Things, `Subscribe` to frame routes; device: `Emit`/`Request` on its own Thing | The tty descriptor; other coordinators; raw USB; sibling devices' Things |
| Cloud account → N vehicles | Account authority at the broker | Per vehicle: a `DelegationId` bound to one instance; `Read`/`Request` on that vehicle's Thing | Any token; sibling vehicles; other providers; the ability to create credentials |
| HA bridge → Python integration | Socket to one worker; egress to the worker only | Worker: `Emit`/`Request` on the Things it announced | Filesystem, network, other entries, the Totem host, the bridge's own Grant |
| `EventSink` | `Subscribe` on everything except ephemeral Schemas (operator Grant) | Append to its own store; optional query replies | `Emit` or `Request` on any device Thing: a sink can record, never actuate |

**Honest caveat.** Attenuation is a security boundary only when the boundary is real. A Tier 0 in-process child can call the operating system directly and ignore `Host`. So Tier 0 is reserved for code the project ships and reviews, and **any Adapter needing ambient OS authority (USB, serial, CAN, raw sockets, mDNS) or holding secret material runs as a separate process even when it ships in the box**. That keeps RULES.md rule 1 intact while making the Grant a boundary rather than a convention. It is a deliberate deviation from the Opus proposal's placement of transports in Tier 0 (§8.2).

### 4.5 Cascading availability without destroying identity

```rust
pub enum Reach { Reachable, Unknown, Unreachable }   // severity: Reachable < Unknown < Unreachable
pub enum Fresh { Fresh, Stale, Unknown }             // severity: Fresh < Stale < Unknown

pub struct Availability {
    pub reach: Reach,
    pub fresh: Fresh,
    pub cause: Option<Path>, // deepest node that caused the degradation
    pub since: Hlc,
}

impl Availability {
    /// A child is never healthier than the path it hangs from.
    pub fn join(parent: &Self, child: &Self) -> Self {
        Availability {
            reach: min_reach(parent.reach, child.reach),   // Unreachable wins
            fresh: min_fresh(parent.fresh, child.fresh),   // worst freshness wins
            cause: deepest_cause(parent, child),
            since: earliest(parent.since, child.since),
        }
    }
}
```

| Parent | Child | Result | Reason |
|---|---|---|---|
| Reachable / Fresh | Reachable / Fresh | Reachable / Fresh | Normal |
| Reachable / Fresh | Reachable / Stale | Reachable / Stale | Child missed its lease |
| Reachable / Stale | Reachable / Fresh | Reachable / Stale | Every observation crosses the stale link |
| Unknown (starting) | Reachable | Unknown | Parent presence not established |
| Unreachable | any | Unreachable | `cause` = parent |
| any | Unreachable | Unreachable | `cause` = child if deeper than the parent's cause |

Freshness uses a **lease per Schema**: a Schema declares its expected reporting interval and `Stale` begins after a small multiple of it (*a design default, inferred*). A battery sensor that reports hourly is not "stale" after 30 seconds.

Five invariants make the cascade non-destructive:

1. **Availability never mutates identity.** A parent outage cannot rename or renumber anything.
2. **Paths are never silently reused.** Retiring a Thing emits `thing.retired`; a new Thing at the same Path requires an explicit `thing.adopt` decision (and, per PRIMITIVES.md, a new hardware unit mints a new stable id unless the user migrates the old one).
3. **Absence is not evidence.** A parent going offline yields `Unreachable`, never deletion. Deletion requires an owner-issued `retire` or a Boot Image change.
4. **Last-known values are retained with provenance** — value plus `as_of`, `cause`, `fresh = Stale`; never presented as current.
5. **Overlays are stored separately from Adapter metadata**, so names, rooms and icons survive every outage and every Adapter replacement.

What the core owns is only *Adapter* health, because routing must fail fast:

```rust
pub struct AdapterHealth {
    pub adapter: AdapterRef,
    pub parent: Option<Path>,
    pub liveness: Liveness,     // Starting | Live | Degraded | Unreachable | Stopped
    pub last_beat: Hlc,
    pub reason: Option<Reason>, // Timeout | Crashed | AuthFailed | ParentDown | Refused
}
```

`effective_liveness(adapter)` walks the parent chain and returns the worst state; a `Request` routed to an effectively `Unreachable` Adapter fails immediately with a typed `unreachable` error instead of hanging. The per-Thing `Availability` projection is computed by the in-box `registry` Adapter and emitted as `availability.changed`, keeping core free of Thing semantics.

**Parent flap damping (XF-1.3).** A two-second USB brownout or Wi-Fi hiccup on a parent would otherwise cascade `Unreachable` then `Reachable` across 80 child Things, emit 160 availability Events, trigger 80 re-announcements and fire every "came online" Flow at once. Three rules stop the storm:

- **Grace before cascade.** A parent's loss of liveness is held for `availability_grace_ms` (default 3 s, configurable 2–5 s — *to be tuned*) before children are marked `Unreachable`. Requests routed during the grace window fail fast with `unreachable`, so nothing hangs; only the *announcement* of the outage is delayed.
- **Hold-down on recovery.** A parent that flapped stays `Unknown` for a hold-down that grows with the recent flap count, so a marginal cable does not look healthy between drops.
- **One Event per subtree.** A cascade is a single `availability.changed` Event scoped to the parent with `cause.kind = Cascade`, not one per child. Flows that react to "came online" see the kind and the flap count and can ignore cascades; re-announcements are jittered.

### 4.6 Independent hot reload, by transport exclusivity

Two counters: `revision` (the code/config version of an Adapter package) and `incarnation` (this running instance; Events and routes carry it so stale replies can be discarded).

```rust
pub enum ReloadPolicy {
    Leaf,           // no children; swap in place
    Subtree,        // break-before-make; children are retained as Unreachable, never deleted
    AdoptChildren,  // make-before-break; legal only for Multiplexed parents
}

pub enum TransportExclusivity {
    Exclusive,      // USB serial, BLE HCI, single-client TCP: one owner at a time
    Multiplexed,    // stateless HTTP, MQTT sessions that tolerate a second client
}

pub enum Control {
    Describe,
    Adopt { child: AdapterRef, expect: Path },
    ExportSession,                    // Subtree reload: hand protocol counters to the next generation
    Drain { deadline: Duration },
    Retire,
}
```

**Leaf reload** (a converter, a lens, a single device Adapter): (1) the supervisor starts generation *n+1* beside *n* with the same manifest and effective Grant; (2) *n+1* re-announces the same Things and slot bindings — accepted because `ThingId` and owner match, duplicates are idempotent; (3) *n+1* signals ready and routes rebind atomically; (4) *n* is asked to `Drain`; in-flight requests complete or fail with `superseded`; (5) if *n+1* fails before ready it is discarded and *n* keeps serving — last-good retention, the pattern in OpenCode's supervisor (`packages/core/src/plugin/supervisor.ts`).

**Parents: the policy follows the hardware (XF-1.3).** Make-before-break cannot work on an exclusive transport. Generation *n+1* either fails with `EBUSY` on the serial device, or steals the socket and desynchronises protocol sequence counters (Zigbee network and security frame counters, Matter message counters) while generation *n* still has frames in flight. So:

| Parent transport | Default policy | Sequence |
|---|---|---|
| **Exclusive** (USB/serial, BLE HCI, single-client local TCP such as some bridge and Modbus links) | `Subtree`, break-before-make | `Drain` → `ExportSession` (frame counters, session keys by sealed handle) → stop *n* → start *n+1* with the imported session → children re-announce. Children are held `Unreachable` with `cause = parent` inside the flap-damping grace window (§4.5), keeping their `ThingId`s, mounts and overlays |
| **Multiplexed** (stateless HTTP, MQTT) | `AdoptChildren` allowed | Make-before-break: start *n+1*, each child explicitly accepts `Adopt`, routes rebind, *n* drains |

The supervisor **refuses** `AdoptChildren` for a manifest that declares `Exclusive`. If any handover times out the supervisor breaks the link: children are marked `Unreachable` with `cause = parent`, keep their identity, and reattach when a parent returns. Nothing is deleted. A leaf's reload never touches siblings because the route table is keyed by `(ThingId, slot, schema)`. `AdoptChildren` for anything beyond stateless HTTP/MQTT parents is deferred past Phase 1 (§7.3).

### 4.7 Confirming Principle 1

| Privilege a built-in might be tempted to take | Available? | Enforcement |
|---|---|---|
| A private `Host` method or direct bus access | No | `Host` is the only export from core; core has no Adapter-crate dependency |
| Skipping grant checks | No | `effective()` is applied before `Host` is constructed |
| A different manifest or lifecycle | No | One manifest, one trait, one supervisor |
| Writing to the path tree directly | No | Only `announce` exists, and it is grant-checked |
| Ambient filesystem/network/radio access | Only as the OS grants the process; not via Totem | Privileged-I/O Adapters run as separate processes; device-word lint in core |
| Surviving removal | No | Every Adapter, including defaults, is removable (RULES.md rule 2) |

The only remaining difference is linkage: an in-process Adapter shares a fault domain and skips serialization — a performance and packaging property documented per tier, not a semantic privilege.

### 4.8 Generalized Thing: Paths, Schemas, slots

#### 4.8.1 Six primitives, no seventh

| Design concept | Primitive | Representation |
|---|---|---|
| Thing | Path (+ Schema bindings) over a stable id | One or more slot bindings; no core struct |
| Trait / capability | Schema | `std.power@1`, signed package, versioned |
| Slot | Path | A typed sub-address `(ThingId, slot)` rendered as a child segment of each mount, bound to a Schema |
| Signal / property | Schema member + Event | `Property` member; values arrive as Events |
| Command / action | Schema member | `Action` member; invoked by a request Event |
| Stream | Schema member | `Stream` member carrying an out-of-band handle |
| Relation | Path hierarchy + `rel.*@1` Events | `parent_of` is structural; other relations are Events indexed by a projection Adapter |
| Adapter | Adapter | Self-describing Thing under `/adapters/...` |
| Flow | Adapter + Route | A Flow instance is a Thing under `/flows/...` |
| Grant | Grant | Path/Schema/verb scoped, attenuable |

This is a deliberate narrowing of Opus's seven primitives (Thing, Interface, Member, Relation, Principal, Grant, Secret) and Neon's eight (Node, Capability, Signal, Command, Stream, Edge, Event, Principal): **Node → Thing, Capability/Interface → Schema, Signal → Property, Command → Action, Edge → relation Event, Principal → Path principal.** The difference is not conceptual disagreement; it is that RULES.md fixes six. Where the narrowing loses something (typed relations as first-class edges) it is flagged in §8.2.

#### 4.8.2 A Thing is a view, not a row

```rust
// totem-adapter-registry (in-box, removable). NOT core.
// Built by folding announcements plus Boot Image pins and overlays.

pub struct ThingView {
    pub id: ThingId,                    // the identity; never changes
    pub path: Path,                     // primary mount; mutable
    pub mounts: BTreeSet<Path>,         // every current address of this Thing
    pub bindings: Vec<SlotBinding>,     // one per slot, possibly several owners
    pub aliases: BTreeSet<Alias>,       // external keys, for matching only
    pub reported: Meta,                 // from Adapters
    pub overlay: Meta,                  // from the overlay layer; wins field by field
    pub availability: Availability,     // derived, never stored
}

pub struct SlotBinding {
    pub slot: Slot,                     // e.g. "power", "battery", "hotend", "camera"
    pub path: Path,                     // thing.path + "/" + slot
    pub schema: SchemaRef,              // "std.power@1"
    pub owner: AdapterRef,
    pub mode: SlotMode,                 // Exclusive | Shared(Merge)
    pub constraints: Constraints,       // narrowed ranges, units, enums
}

pub struct Slot(pub Arc<str>);          // validated segment, no device semantics
```

Consequences: **zero hard-coded device types** (core matches Paths and Schemas, never a kind); **slots are routable** (a Grant on `/vehicles/<vin>/battery` is a Grant on a real Path); **fusion is announcement-level** (no merge API to design); **deletion is not implied** (an empty Path can be tombstoned but not silently reused).

#### 4.8.3 Schemas as signed packages

```rust
pub struct Schema {
    pub name: SchemaName,        // "std.energy.battery@1"; major in the name
    pub minor: u16,              // additive only
    pub members: Vec<Member>,
    pub retention: RetentionHint,// advice to sinks
    pub fusion: FusionHint,      // how a slot may be shared
    pub semantics: Vec<Iri>,     // SAREF / Matter / vendor ontology mapping
}

pub enum Member {
    Property {
        name: MemberName,
        ty: Ty,
        access: Access,          // r | rw
        unit: Option<Ucum>,      // code, not a string ("Cel", "W", "USD")
        desired: bool,           // supports reported/desired twin
    },
    Action {
        name: MemberName,
        input: Ty,
        output: Ty,
        effect: SideEffect,      // Read | MutateLocal | MutatePhysical | Security | Financial | Egress
        idempotency: Idem,       // Idempotent | NonIdempotent | Keyed
    },
    Event { name: MemberName, payload: Ty },   // payload type of a bus Event
    Stream {
        name: MemberName,
        media: MediaType,
        direction: Direction,    // Ingress | Egress | Duplex
    },
}
```

Schema packages are data — schema files plus a signature, loaded at boot. Core compiles the type language (a WIT-like record/variant/enum/list/option/result subset) and knows nothing about lights or cars. Units are [UCUM](https://ucum.org/) codes; ontology hints ([SAREF](https://saref.etsi.org/), Matter cluster ids) live in the Schema. Versioning: **major in the name** (a lens is required to bridge), **minor additive** (consumers ignore unknown members), **no core migration code**.

```rust
pub struct LensManifest {
    pub from: SchemaRef,
    pub to: SchemaRef,
    pub lossy: Lossy,            // No | Documented(Vec<Field>)
}
pub trait Lens: Send + Sync {
    fn project(&self, input: &Value) -> Result<Value, LensError>;
}
```

A lens Adapter subscribes to `from` on a source Path and emits `to` on a target Path; chains are stacked Adapters. Core never coerces implicitly: with no lens installed the types do not match and the Flow fails with a typed error. That is the difference between "general" and "magic".

#### 4.8.4 Multi-Adapter fusion: identity, exclusivity, overlays

**Identity claims.** An Adapter declares external keys (`vin:<…>`, `zigbee:ieee:<…>`, `mac:<…>`, `serial:<vendor>:<…>`, `ha:entity:<…>`) and the SDK proposes a default **mount** from them (`/vehicles/{vin}`, `/house/{room}/{class}/{serial}`, `/places/{place}/weather`). The mount is an address, not the identity: moving a plug from the hall to the bedroom emits `path.moved@1` and changes nothing that Flows, Grants, overlays or history point at, because they all pin to `ThingId` (XF-1.1). Core checks only that two live bindings at one Path are compatible (same Schema, disjoint slots, or explicitly shared); it does not know what a VIN is. On a storage-less install the `ThingId` itself is derived deterministically from the strongest identity claim with a name-based UUID ([RFC 9562](https://www.rfc-editor.org/rfc/rfc9562.html)), so it is reproduced after a restart without being remembered; with a `CommitStore` it is minted once and recorded (§8.1).

**Exclusive slot ownership.** `SlotMode::Exclusive` is the default; a second claim is rejected with `slot.conflict` carrying both Adapter refs. `Shared(Merge)` is opt-in by the Schema (for example a position slot fed by cloud and GPS) with the merge strategy declared in the Schema. Reported/desired is a property-level twin: a desired value is a `Request`, never a write.

**Conflict policy, in order:**

1. A Boot Image pin wins: `pin { alias, path, slot_owner }`.
2. Otherwise a claimant wins only if it declares `authoritative = true` for that slot in its manifest (narrower authority says nothing about correctness, so "narrower Grant wins" is rejected).
3. Otherwise the slot is **quarantined**: served as `Unknown` with `cause = conflict`, an `identity.conflict` Event is emitted, and the user resolves it with an overlay or a pin. Silent last-writer-wins fusion is forbidden because it lets two sources corrupt each other.

**User overlay precedence.**

```toml
[[overlay]]
path = "/vehicles/<vin-a>"
name = "Family car"          # wins over adapter-reported name
room = "/places/main/garage"
icon = "vendor:car"

[[overlay.slot]]
path = "/vehicles/<vin-a>/battery"
hidden = false
```

The `registry` Adapter merges at read time, `overlay > adapter reported`, field by field — "the user's choices win", generalised to every Thing field. Overlays never key on Adapter incarnation, so they survive outages, replacements and reboots (when the Boot Image or a `config.store` Adapter is present). Remove the overlay Adapter and the system still works with reported metadata.

#### 4.8.5 Generality check

Every row uses only Paths, Schemas and slots. No row implies a core type.

| Thing | Path (example) | Slots → Schemas | Relations / streams | Notes |
|---|---|---|---|---|
| Light bulb | `/house/hall/light/ceiling` | `power` → `std.power@1`; `dimmer` → `std.dimmer@1`; `color` → `std.color@1` | `via` bridge; `located_in` hall | A bulb is three Schemas on one Path |
| Zigbee stick | `/adapters/zigbee0` | `radio` → `zigbee.coordinator@1`; `link` → `transport.serial@1` | Stream: raw frames; `via` USB Adapter | The radio is a Thing, not config |
| Car (cloud + OBD-II) | `/vehicles/<vin>` | `battery` → `std.energy.battery@1`; `location` → `std.geo.position@1`; `cabin` → `std.climate@1`; `lock` → `std.lock@1`; `diagnostics` → `std.obd@1` | `owned_by` person; Stream: CAN frames; two owners, different slots | Fusion by VIN alias |
| Phone | `/people/<id>/phone` | `presence` → `std.geo.position@1`; `battery`; `notify` → `std.notify@1`; `sensor` → `std.motion@1` | `represents` person; Stream: camera | The client is a provider too (§6.7) |
| Calendar | `/accounts/calendar/<acct>` | `calendar` → `std.calendar@1` | `owned_by` person | Data is Events, not a device |
| Bank feed | `/money/<account>` | `ledger` → `std.ledger@1` | Stream: statement import | Read-only facts; actions are `Financial` risk |
| 3D printer | `/workshop/printer/<serial>` | `hotend`, `bed`, `chamber` → `std.thermal@1`; `job` → `std.job@1`; `camera` → `std.camera@1` | Streams: camera, console | Three thermal slots, one Path: the slot test case |
| Weather service | `/places/<place>/weather` | `forecast` → `std.weather.forecast@1`; `observation` → `std.weather.observation@1` | Sub-entries per location | Account Adapter with repeatable locations |
| LLM | `/agents/<id>/model` | `chat` → `std.inference.chat@1`; `embed` → `std.inference.embed@1`; `usage` → `std.usage@1` | Stream: tokens; `uses_secret` vault handle | A grantable principal and a Thing |
| Robot | `/house/<room>/robot/<serial>` | `motion` → `std.motion.plan@1`; `power`; `camera`; `dock` → `std.dock@1` | Streams: telemetry, video | Long actions return a Job Thing |
| Person | `/people/<id>` | `presence` → `std.presence@1`; `identity` → `std.person@1` | `represents` phone; `member_of` household | Not a device class; a Path |
| Place / room | `/places/main/hall` | `spatial` → `std.spatial.container@1`; `climate` → `std.climate.zone@1` | `contains` Things | Rooms are Things, so Grants and Flows address them |
| Adapter | `/adapters/hue-bridge-1` | `self` → `std.adapter@1`; `config` → `std.adapter.config@1` | `parent_of` children; `uses_secret` | Supervision is observable and grantable |
| Flow | `/flows/hall-motion-light` | `rule` → `std.flow@1`; `run` → `std.flow.run@1` | `subscribes_to` sources; `acts_on` targets | Listed, granted and audited like a door |

A room being a Thing is the strongest generality test: if places, people, Adapters and Flows are all Paths with Schemas, no device taxonomy survives in the core.

#### 4.8.6 Adapters and Flows as Things

```toml
[interface]                     # schema file, std package
name = "std.adapter"
version = "1.1.0"

[property.health]               # enum { starting, live, degraded, unreachable, stopped }
[property.generation]           # u64, monotonically increasing
[property.parent]               # path
[action.reload]                 # effect = "mutate_local"; ask by default for agents
[action.drain]
[action.retire]                 # effect = "security"; owner only
```

Agents discover the system with the same query language they use for devices; lifecycle changes are grant-checked and audited; a Flow that restarts a wedged Adapter is just a Flow with a `Request`. Opus reached the same conclusion from the Thing/Interface direction, and Neon from the Node/Capability direction — a convergence worth acknowledging.

### 4.9 Stateless core with two optional, removable persistence contracts

#### 4.9.1 What the core may keep in RAM

| In RAM | Why it is core | Rebuilt at boot from | Is it "storage"? |
|---|---|---|---|
| Mount index + slot bindings | Routing and conflict detection | Adapter announcements + Boot Image pins | No — routing index |
| Compiled Schema registry | Payload validation | Schema packages in the Boot Image | No — compiled artifact |
| Grant table | One enforcement point | `policy.toml` / `grants.toml` in the Boot Image | No — in-RAM copy of config |
| Adapter table + health | Supervision, attenuation, fail-fast | `adapters.toml` in the Boot Image | No |
| Route table | Subscription matching | Adapters' `subscribe` calls on start | No |
| HLC, queues, in-flight table, trace registry (§3.6) | Ordering, delivery, deadlines, loop prevention | Nothing; transient | No |

Explicitly **not** in core: desired values, aliases learned by discovery, overlays, history, audit records, metrics, Flow runtime state, credentials, sessions. **Last values** are the one contested item: PRIMITIVES.md decides on retained Schemas in bus memory (the `Latest` map, §3.1.2); one research track argues RULES.md rule 6 ("caches are adapters") puts even that in a `state.cache` Adapter. This synthesis keeps the recorded decision and the Adapter as its fallback, and lists the question in §8.1.

#### 4.9.2 Two persistence contracts, both Adapters, both removable

The earlier draft wanted a strictly stateless, drop-oldest asynchronous bus *and* crash-safe durable Flows, and never reconciled the two (XF-1.2). A Flow engine that emits a `Dispatch` and then relies on a lossy sink to persist `{state, next timer}` will, on a crash between the two, either actuate twice on restart or silently lose "turn the valve off in 20 minutes". A client that reads a value and submits `expected_revision` races sink lag. The fix is to stop pretending one mechanism serves both needs.

| | **`EventSink`** | **`CommitStore`** |
|---|---|---|
| Purpose | Telemetry, rolling history, replay log, time series, blobs | Flow `{state, outbox, timers}` checkpoints; `grant_epoch` and the revocation list; trust-metadata floor; runtime configuration; the `ThingId` registry; fail-closed audit entries |
| Delivery | Asynchronous subscriber with its own bounded queue | Request Event answered by a settlement **after** the write is durable |
| Under load | Drops oldest and emits `sink.lag` | Applies backpressure to the caller; never drops |
| On the hot path | Never. The core never blocks a publisher on it | Only for the callers that asked: a durable Flow step, a Grant change, an audited `security` action |
| Atomicity | Per batch, idempotent on `EventId` | One transaction per commit; all-or-nothing across power loss |
| Threading | Its own writer task | A **dedicated OS writer thread**; a synchronous write never runs on an async worker thread, so a 50–500 ms fsync stall on a microSD card (*reviewer estimate, to be measured*) cannot stall the Safety lane |
| `revision` | Does not assign one | Assigns the per-Thing `revision` inside the commit transaction |
| In `realtime` | Absent | Absent |

```rust
pub enum SinkRole { EventLog, TimeSeries, Blob, Snapshot }

#[async_trait::async_trait]
pub trait EventSink: Send + Sync {
    fn role(&self) -> SinkRole;
    fn accepts(&self, e: &Event) -> bool;
    async fn append(&self, batch: &[Event]) -> Result<Ack, SinkError>; // idempotent on EventId
    fn lag(&self) -> Lag;
}

pub enum CommitDomain { FlowCheckpoint, GrantEpoch, Revocation, TrustFloor, Config, ThingRegistry, Audit }

/// Exposed as request Schemas; shown as a trait for clarity. Not a core API.
pub trait CommitStore: Send + Sync {
    /// Durable and atomic when it returns Ok.
    fn commit(&self, txn: CommitTxn) -> Result<CommitReceipt, CommitError>;
    fn read(&self, domain: CommitDomain, key: &CommitKey) -> Result<Option<Bytes>, CommitError>;
    fn health(&self) -> CommitHealth;   // includes the reserved audit quota remaining
}

pub struct CommitReceipt { pub revision: Option<Revision>, pub next_seq: Option<u64> }
```

Rules that follow:

- **Core still has no storage call.** Both contracts are ordinary Adapters reached by Routes and request Events. The bus runs with neither. There is no "storage ready" state in the kernel.
- **Narrowing applies before it is durable; widening applies only after.** A revocation takes effect in RAM at once (it increments `grant_epoch`) and is then committed. A new Grant, a saved approval or a `For(d)` approval takes effect only when the commit has settled. A crash can therefore lose a permission, never resurrect one.
- **`expected_revision` is honest.** It is valid only for Things with a committed Schema and a healthy `CommitStore`; otherwise the request is rejected with `revision_unavailable`. There is no optimistic concurrency against an uncommitted, lagging sink.
- **Fail-closed audit is a commit, with reserved room (RT F-6).** An owner who wants it writes `require_audit = true` on specific actions (§8.1); the enforcement point then requires a healthy `CommitStore` whose `Audit` domain has reserved quota that Adapter log volume can never consume, and the audit entry is committed before the action is dispatched. A `safety` action with a `fail_safe` mode is never gated on a commit: its audit entry is written after.
- **Retention hints come from Schemas; the sink decides and enforces.** A deployment that outgrows SQLite swaps in another `EventSink` with no core change.

*(Rendered & verified: [`diagrams/10-eventsink-commitstore-boot-profiles.svg`](./diagrams/10-eventsink-commitstore-boot-profiles.svg))*

```mermaid
flowchart LR
  AD["Any Adapter"] -- "emit" --> CORE["Core: validate Schema, check Grant,<br/>stamp bus time and seq, route"]
  CORE --> FL["Flow engine Adapter"]
  CORE --> REG["registry Adapter<br/>Things, aliases, availability in RAM"]
  CORE -- "route copy, own bounded queue,<br/>drop-oldest with sink.lag" --> ES["storage.rolling<br/>EventSink, 14 d default"]
  FL -- "commit request: state, outbox, timers" --> CS["config.store<br/>CommitStore, dedicated writer thread"]
  CS -- "settlement after durable write" --> FL
  POL["policy Adapter"] -- "grant epoch, revocations, approvals" --> CS
  BOOT["Boot Image<br/>operator-owned, read-only"] -. "read at boot, never written" .-> CORE
  CS -. "runtime edits layered over the Boot Image at boot" .-> CORE
  ES -. "replay source Adapter: origin Replay, never re-acts" .-> CORE
  RT["realtime profile:<br/>neither store installed,<br/>zero disk writes"] -. "CI-tested" .-> CORE
```

#### 4.9.3 Boot Image and runtime mutation: said plainly

Principle 8 forbids the server storing knowledge by default. It does not forbid the server *reading deployment input*, any more than a binary reading its config file is "storing" it. The earlier draft then went a step too far and described runtime changes as "config commits" into the next Boot Image through a sink role. That would have been a mutable database with worse atomicity and a real risk of torn writes on an SD card at power loss, presented as if the server wrote nothing (XF-1.2). The honest split:

- **Boot Image (operator-owned, read-only, optional):** declarative, reviewable in git, mounted read-only. The server has **no** code path that writes it. A lint asserts the core crate contains no filesystem-write call.
- **`config.store` (a `CommitStore` Adapter, server-written, removable, visible):** everything the running system changes about itself — a paired bridge, a renamed light, an agent-authored Flow, a one-hour Grant, a minted `ThingId`. Writes are atomic transactions (SQLite in WAL mode with full synchronous commits, on its own writer thread; [WAL](https://www.sqlite.org/wal.html)), so power loss leaves the previous committed state, never a half-written file.
- **Effective configuration at boot = Boot Image, overlaid by the `config.store` journal.** `totem config export` writes the journal out in Boot Image format so an operator can review it and fold it into git. That is an operator action, never an automatic rewrite.

```text
boot/
├── adapters.toml      # which Adapters, parent, package, runtime, vault handles
├── schemas/           # signed schema packages (or a lockfile of package digests)
├── lanes-risk.toml    # signed lane table and owner risk bindings (see security-model.md §5.1)
├── policy.toml        # owner policy: default deny, role -> grant templates
├── grants.toml        # static grants for Adapters, users, agents, nodes
├── pins.toml          # alias -> ThingId pins, slot owner pins, mounts
├── overlays.toml      # names, rooms, icons, hidden flags (user choices)
└── flows/
    └── hall-motion-light.toml
```

```toml
# adapters.toml (excerpt)
[[adapter]]
path     = "/adapters/hue-bridge-1"
package  = "hue-bridge@1.8.2"
runtime  = "wasm"
parent   = "/adapters/philips"
credential = "vault:hue/bridge-1"   # handle, never a secret

# grants.toml (excerpt)
[[grant]]
principal = "/adapters/hue-bridge-1"
verbs     = ["read", "emit", "request", "subscribe"]
scope     = { subtree = "/house/hall" }
schemas   = ["std.power@1", "std.dimmer@1", "std.color@1"]
effect    = "allow"

# flows/hall-motion-light.toml (excerpt)
[[flow]]
id    = "hall-motion-light"
state = "none"                     # none | ephemeral | durable
when  = { path = "/house/hall/motion", schema = "std.motion@1", where = "occupied" }
then  = [{ path = "/house/hall/light/ceiling", action = "std.power@1.set", args = { on = true } }]
```

#### 4.9.4 Two honest install profiles and their boot semantics

| | **`realtime`** (strict Principle 8, CI-tested) | **`standard`** (default home install) |
|---|---|---|
| Installed | `registry` and `state.cache` in RAM; `audit.ring` (bounded RAM) | + `config.store` (`CommitStore`) + `storage.rolling` (`EventSink`, 14-day SQLite WAL — *default to be tuned; 14 days covers two weekly cycles and the simulate window*) |
| Disk writes by Totem | **Zero** | Two files, both named at onboarding, each removable with one command |
| Configuration | Read-only Boot Image, or configured through the API into RAM | Boot Image (optional) overlaid by the `config.store` journal |
| Runtime Grants and approvals | Ephemeral; void on restart (new bus epoch) | Persist; `grant_epoch` and revocations persist |
| Thing identity | Derived from identity claims and Boot Image pins | Minted once and recorded |
| Durable Flows and timers | Refuse to activate, loudly | At-least-once from the commit onwards |
| History, replay, `simulate --since` | None beyond the live stream | 14 days |
| Audit | Live Events and a RAM ring; "audit retention: none" shown permanently | Committed, hash-chained, rolling |
| Trust-metadata floor | In memory; new installs need a fresh online check | Persisted; rollback protection across restarts |
| Sealed secrets | Only if a vault Adapter and a hardware root exist; otherwise re-pair | Same |
| Intended use | Kiosk, demo, privacy-maximal, testing | Home |

An `archive` profile (long-retention event log, blob store, external hash-chained audit sink) is a later addition. The onboarding screen for `standard` says, in plain words, what is kept and for how long, and offers `realtime` beside it. Runtime persistence is never described as invisible.

**Boot, in order (both profiles):**

1. Core reads the Boot Image if present. Core itself performs no other disk access.
2. Compiles Schema packages and the signed lane and risk tables; builds the path index; loads owner policy and static Grants. The clock starts `Unsynced` (§3.6).
3. Starts persistence Adapters first if installed. `config.store` replays its journal: runtime configuration, `grant_epoch`, revocations, the trust floor, the `ThingId` registry. If it is absent, a new bus epoch begins with no runtime Grants at all.
4. Starts Adapters in topological order of the supervision tree (parents first) with jitter to avoid a thundering herd (*inferred mitigation*).
5. Each Adapter re-announces its Things and slot bindings and reports current observations. **Every `safety` output starts in its declared safe state** until a live Flow or a human commands it (§3.5.5).
6. `registry` builds Thing views and joins availability; current values populate in RAM. An event-log `EventSink` may seed projections by replay.
7. Durable Flows load their checkpoints, run `migrate` if the code changed, and re-dispatch any outbox entries that were committed but not marked done.
8. First client connects. "First boot" and "restart" differ only in the state of the Adapters and stores.

The inversion versus Home Assistant: **Adapters are the durable source of truth for their own Things; the core is a cache of their announcements.** Re-announcement is a contract requirement and a conformance test ("announce twice, same `ThingId`s, no duplicates"; "restart, same `ThingId`s").

#### 4.9.5 Replay without re-acting

Replay is a source Adapter, not a core feature: Events carry `origin = Replay` and `historical = true`; property observations replay into projections only and never trigger actions; requests are **never** replayed (pure `Read` actions may be, if a Sink tagged them); stream handles are dropped; a replay Grant is separate, so a replay Adapter cannot impersonate a live one.

#### 4.9.6 The Principle 8 accounting, stated plainly

| Concern | No storage, Boot Image present | No storage, no Boot Image | Reconciliation | Residual risk |
|---|---|---|---|---|
| Owner policy | Survives (`policy.toml`) | Lost; default deny, inert until configured | Policy is config, not knowledge | A lost Boot Image locks everyone out until re-provisioned |
| Static Grants | Survive | Lost | Same | — |
| Delegated Grants (agent consent "for 1 hour") | Lost on restart; re-consent | Lost | Security-positive default | Poor experience for long-running agents; this is what `config.store` in the `standard` profile is for |
| User overlays | Survive | Lost; reported metadata shows | Overlay is operator intent | Runtime overlay edits need the `config.store` Adapter |
| Thing identity / aliases | Recomputed from identity claims; pins survive | Recomputed; merge decisions recomputed | Identity is derived or pinned, not accumulated | A vendor changing its serial format needs a pin; **stable-id persistence across restarts needs a decision** (§8.1) |
| Flow definitions | Survive | Lost | Flows are config | Agent-authored Flows need the `config.store` Adapter, or stay proposals |
| Flow runtime state | Lost; `durable` Flows refuse to start | Same | `state = none \| ephemeral \| durable` | A durable Flow silently degrading would be wrong; it must fail loudly |
| In-flight Jobs | Lost; marked `interrupted` | Lost | Re-announce reconciles | A printer may still be printing while Totem says interrupted; a `safety` output boots to its declared safe state (§3.5.5) |
| Event history / replay | None | None | Event-log `EventSink` | No time travel without storage, by design |
| Audit trail | Bounded RAM ring if installed | None | `audit.ring`, or fail closed for `Security`/`Financial` | A ring buffer is not tamper-evident |
| Discovered aliases | Recomputed by discovery | Recomputed | Discovery is an Adapter | Slow discovery delays identity |
| Credentials / sessions | Held by Adapters or a vault Adapter; otherwise re-auth | Same | Principle 8 already puts credentials in Adapters | Re-consent loops with rate-limiting providers |
| Schema packages | Boot Image | None; core cannot validate | Boot Image or a package Adapter | A Schema update is a boot-state change |

Remaining tensions, not hidden: (1) is a read-only Boot Image "storage"? (2) the default ships storage, so the stateless path rots unless continuously tested; (3) delegated Grants — ephemeral consent is safer, persistent consent is more Jarvis-like; (4) durable Flow state lives in a `CommitStore` with the engine stateless, enforced by the Flow Schema; (5) fail-closed audit can stop a door unlocking on a full disk — right for a lock, wrong for a heating valve; the side-effect class is too coarse. All five are carried to §8.1.

#### 4.9.7 Feature placement and risks

| New feature | RULES.md answer | Why |
|---|---|---|
| Support a new car brand | Adapter (cloud account) + Schema package if new data | No core change; VIN path convention reused |
| "All lights in a room" virtual Thing | Flow or lens Adapter | Routes from member Paths to a group Path |
| Durable energy counters | Sink + Schema retention hint | Persistence is an Adapter |
| A new unit (BTU/h) | Schema change (UCUM code) | New data, not a new core type |
| Per-member Grants | Core decision record | Attenuation decidability changes |

| Risk | Mitigation | Residual |
|---|---|---|
| Attenuation is theatre for in-process Adapters | Privileged I/O out of process; Tier 0 review | Tier 0 code can still call the OS |
| Schema fragmentation ("50 light traits") | Curated `std.*` package, conformance suite, promotion path from `vendor.*` | Ecosystem pressure is real |
| Path collisions break fusion | Deterministic derivation, pins, quarantine, conflict Events | A bad vendor serial still needs a pin |
| Reboot stampede | Jittered bring-up, parents first, staged announcements (*inferred*) | Cloud rate limits can still bite |
| Sink lag and disk wear | Bounded queues, drop-oldest, single writer, retention hints | SD-card wear remains a hardware issue |
| Replay re-acts | `origin = Replay`, no action replay, separate replay Grant | A buggy Sink rewriting `origin` is a supply-chain risk |
| Boot Image drift | `config.drift` Events when runtime reality differs | Drift is visible, not prevented |
| Overlay hides a fault | Field-level precedence, explicit "reset to reported" | Users can rename a real fault away |

---


## 5. Multi-tier Rust Adapter isolation and host-brokered radios

Tier is an **execution property recorded in the manifest and honoured by the supervisor**, not a new primitive and not a rank. The Opus proposal (Tier 0 static / Tier 1 WASM / Tier 2 process) and the Neon proposal (static Rust / WASM Components / sidecars) reached the same split independently; that convergence is a strong signal, and this section keeps their shape while adding budgets and the hardware floor.

*(Rendered & verified: [`diagrams/04-multitier-sandbox-radios.svg`](./diagrams/04-multitier-sandbox-radios.svg))*

```mermaid
flowchart TB
  subgraph T0["Tier 0 - vetted in-box Rust, linked into totemd, no secret types linked"]
    K["totem-core<br/>bus, path index, Schema registry,<br/>grant check, supervisor"]
    RT["Runtime Adapters<br/>runtime.wasm, runtime.process"]
    INB["In-box Adapters<br/>api.http, policy, clock, registry,<br/>SQLite stores on their own writer threads"]
  end
  subgraph T1["Tier 1 - Wasmtime and WASI 0.2 components - default"]
    W1["Cloud Adapter<br/>typed HTTP via host, no secrets import"]
    W2["Thing and lens Adapters"]
    W3["Third-party Flow<br/>imports: emit-effect, schedule-timer"]
  end
  subgraph T2["Tier 2 - confined processes, own UID, non-dumpable"]
    V["vault.sealed<br/>hardware-rooted keys"]
    B["auth.broker<br/>one instance per credential family"]
    EG["net.egress chokepoint<br/>terminates TLS for Tier 1"]
    SB["transport.serial broker<br/>holds the tty exclusively"]
    R1["Radio sidecar<br/>Zigbee, Z-Wave, Thread, Matter"]
    DF["discovery.fetch parser<br/>no privileges, LAN-only"]
    R2["HA Python worker<br/>4 GB boards and up"]
  end
  OS["OS sandbox<br/>namespaces, Landlock, seccomp with ioctl allowlist, cgroups v2"]
  HW["USB, serial, BLE, LAN"]
  NET["Internet - pinned exact hosts"]
  K --- RT
  K --- INB
  RT -- "WIT imports linked only if granted" --> W1
  RT --> W2
  RT --> W3
  RT -- "framed CBOR-RPC over UDS, peer credentials checked" --> T2
  W1 -- "typed operation, never a URL" --> B
  W1 -- "host-id and relative path" --> EG
  B --> EG
  EG --> NET
  EG --> HW
  R1 -- "byte pipe, never a tty descriptor" --> SB
  SB --> HW
  B -. "unseal by handle" .-> V
  T2 --> OS
```


### 5.1 Why untrusted Rust dynamic libraries are rejected

Rust has no stable ABI ([Rust Reference: ABI](https://doc.rust-lang.org/reference/abi.html)). `abi_stable` narrows the problem to a stable subset of types but creates no fault boundary: a loaded library shares the address space, allocator, runtime, signal handlers and credentials of `totemd` ([`abi_stable`](https://docs.rs/abi_stable/latest/abi_stable/), [`libloading`](https://docs.rs/libloading/latest/libloading/)). A panic, segfault, out-of-memory or abort in a dynamic library kills the whole hub; unloading is unsafe in practice (thread-local destructors, leaked statics, duplicated runtimes); distribution becomes target triple × compiler ABI × OS; and no per-library memory, CPU or syscall limit can be enforced in-process. **CI denies `libloading` in the core and in third-party Adapter manifests.**

### 5.2 Tier 0 — vetted in-box static Rust Adapters

A Tier 0 Adapter is a Rust crate compiled into the `totemd` **composition binary**, never into `totem-core`: `totem-core` depends only on the public Adapter API; `totemd` is the composition root. It implements the same contract and receives the same `Host` handle and Grants. What belongs here: runtime Adapters (`runtime.wasm`, `runtime.process`), the HTTP/API Adapter, the policy Adapter, the clock Adapter, the `registry` Adapter and the SQLite persistence Adapters (each with its own writer thread). What never belongs here: `vault.sealed`, `auth.broker`, any Adapter that holds secret material, and any Transport Adapter that owns an OS handle — those are Tier 2 processes even though they ship in the box (§5.7).

Tier 0 is a **trust decision, not a sandbox**. Practical defences:

- compile `totemd` with unwinding, not abort-on-panic, so `catch_unwind` works ([`catch_unwind`](https://doc.rust-lang.org/std/panic/fn.catch_unwind.html));
- wrap every Adapter callback in `catch_unwind(AssertUnwindSafe(...))`;
- run each Adapter instance on its own task, supervised with a `JoinSet` ([docs](https://docs.rs/tokio/latest/tokio/task/struct.JoinSet.html)); a panicking task returns a join error instead of killing the process;
- give each generation a cancellation token; on panic mark the Adapter unhealthy, emit a lifecycle Event, drop all scoped registrations, restart with backoff;
- `#![forbid(unsafe_code)]` in Adapter crates, pinned dependencies, fuzzed public API, small core;
- no poisoned global locks on the Adapter path.

```rust
// Tier 0 view of the single contract (see the reconciliation table in §4.3).
pub trait Adapter: Send + Sync + 'static {
    async fn activate(&self, host: Host, cfg: Config) -> Result<(), AdapterError>;
    async fn on_event(&self, ev: Event) -> Result<Vec<Emission>, AdapterError>;
    async fn poll(&self, now_ms: u64) -> Result<Vec<Emission>, AdapterError>;
    async fn on_request(&self, req: Request) -> Result<Vec<Emission>, AdapterError>;
    async fn health(&self) -> Health;
    async fn deactivate(&self);
}

// Supervisor-side containment, abbreviated.
let task = tokio::spawn(async move {
    let result = AssertUnwindSafe(adapter.on_event(event)).catch_unwind().await;
    match result {
        Ok(Ok(emissions)) => Ok(emissions),
        Ok(Err(e)) => Err(AdapterError::from(e)),
        Err(_panic) => {
            lifecycle.emit(Event::adapter_panicked(&adapter_id));
            Err(AdapterError::Panicked)
        }
    }
});
```

`catch_unwind` does not catch aborts, segfaults, native stack overflow or out-of-memory; a panic can still corrupt shared process state in principle. That is exactly why Tier 0 is limited to vetted code, and why high-risk or fast-moving code belongs in Tier 1 or Tier 2.

### 5.3 Tier 1 — Wasmtime + WASI 0.2 Component Model (default)

**Why default.** A component starts with no ambient authority and gets only what the host links ([WASI](https://wasi.dev/)); the Component Model gives a typed, language-agnostic ABI in WIT ([Component Model](https://component-model.bytecodealliance.org/)); Wasmtime provides separate linear memories, a configurable stack, fuel, epoch interruption and resource limiters ([`Config`](https://docs.wasmtime.dev/api/wasmtime/struct.Config.html), [`Store`](https://docs.wasmtime.dev/api/wasmtime/struct.Store.html)).

**Estimated share.** Cloud REST/WebSocket Adapters, calendars, weather, bank feeds, LLM providers, simple LAN HTTP devices, Schema packs, Flow logic and UI logic are the large majority of third-party Adapter count: **85–90% (*estimate*)**, consistent with Opus's "default for third parties" and Neon's "~90%"; validate against registry telemetry once a registry exists.

```rust
let mut cfg = Config::new();
cfg.wasm_component_model(true);
cfg.async_support(true);                 // async host calls and component async
cfg.consume_fuel(true);                  // deterministic per-call budget
cfg.epoch_interruption(true);            // cheap wall-clock preemption
cfg.max_wasm_stack(512 * 1024);          // default is 512 KiB
cfg.memory_reservation(64 << 20);        // cap virtual reservation per memory
cfg.guard_before_linear_memory(false);   // optional; reduces VA
cfg.memory_init_cow(true);

let mut pool = PoolingAllocationConfig::default();
pool.total_memories(128)
    .max_memory_size(32 << 20)           // must be <= memory_reservation
    .max_instances(128)
    .max_tables(128)
    .total_stacks(128);
cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
let engine = Engine::new(&cfg)?;

let limits = StoreLimitsBuilder::new()
    .memory_size(16 << 20)
    .table_elements(10_000)
    .instances(1).tables(8).memories(1)
    .build();
store.limiter(|state| &mut state.limits);
store.set_epoch_deadline(ticks);
store.epoch_deadline_trap();   // or epoch_deadline_async_yield_and_update
store.set_fuel(fuel_per_call)?;
```

The pooling allocator reserves a large virtual range per slot (documented as roughly 6 GiB per slot at defaults, with 1,000 memories and a 4 GiB maximum by default — [`PoolingAllocationConfig`](https://docs.wasmtime.dev/api/wasmtime/struct.PoolingAllocationConfig.html)), so Totem caps `memory_reservation` and `max_memory_size` per platform: 64–512 slots then cost virtual address space, not RSS.

| Mechanism | Determinism | Cost | Use |
|---|---|---|---|
| Fuel | Deterministic instruction budget | Documented as up to 2–3× slower than epoch in some measurements | Request handlers and untrusted compute |
| Epoch | Non-deterministic wall-clock timeslice | Cheaper | Always-on Adapters, runaway-loop protection |
| Both | Defence in depth | Higher | **Default for third-party Adapters** |

Epoch checks happen at certain points only, and bulk-memory operations check at the start; strict time limits therefore also need linear-memory caps. Totem uses both plus `StoreLimits`.

| Concern | WASI 0.2 | WASI 0.3 | Totem handling |
|---|---|---|---|
| ABI stability | Stable, broad toolchains | Newer; async/streaming maturing across languages (*inferred*) | **WASI 0.2 only in Phases 0–1**; 0.3 is deferred (§7.3) |
| Async model | Poll-based | Native `stream`/`future` ([WASI 0.3](https://wasi.dev/releases/wasi-p3)) | `poll-events` for 0.2; `subscribe -> stream<event>` for 0.3 |
| Host push | Guest polls | Host pushes over a stream | Host-driven `on-event` for both; `poll` is the pull path |
| Sockets | `wasi:sockets` optional | Similar | **Never granted**; host provides `net-http`, `net-socket`, `net-ws`, `net-mqtt` |
| Languages | Rust, Go, C/C++, JS, pure Python | Rust strongest (*inferred*) | Compiled guests are first-class; interpreter-embedding guests are a separate memory class (below); fall back to Tier 2 for native/vendor SDKs |
| Tooling | Mature | Evolving | Conformance suite; pinned toolchain and Wasmtime versions |

**The host owns sockets and push channels, not the guest.** **Hot reload:** precompile to `.cwasm` at install, store a content hash, instantiate generation N+1, run activation and health checks, atomically swap route bindings, drop generation N; keep last-good on failure. Instance swap is milliseconds (*estimated*).

**Guest classes: the 16 MiB budget is for compiled guests (XF-1.5).** A lean Rust, TinyGo, C or Zig component fits a 16 MiB store limit. A component built with a JavaScript or Python toolchain embeds an interpreter: tens of megabytes of artifact and tens of megabytes of linear memory at idle (*reviewer estimate: roughly 10–25 MB for JavaScript and 20–40 MB for Python; to be measured*). Rather than quadruple every budget, the manifest declares a class:

| `guest_class` | Languages | Store limit (*default*) | Availability |
|---|---|---|---|
| `compiled` (default) | Rust, TinyGo, C/C++, Zig, AssemblyScript | 16 MiB | Every platform |
| `embedded-interpreter` | JavaScript and Python components | 64 MiB | 4 GB boards and up; counted against a small per-platform quota; shown at install |

The "85–90% of Adapters fit Tier 1" estimate above assumes compiled guests or small interpreter guests on a board with room for them. It does not assume guests carry their own TLS stack: compiling a TLS library and a root-certificate bundle into every third-party component would add megabytes per binary, freeze stale trust roots inside dozens of Adapters, and exhaust fuel in interpreted guests. Sockets and TLS belong to the host-brokered egress path (§5.6.5).

**Per-principal resource accounting (RT F-6).** `StoreLimits` bounds one instance and the pooling allocator bounds the Engine; nothing in the earlier draft bounded an *Adapter*, so one Adapter spawning child instances during a hot reload could exhaust the pool for everyone. Instance slots are therefore accounted per principal, and a spawn is refused unless `2 × instances + reserve ≤ total`: two-generation headroom for hot reload is a checked invariant, not a budget slide.

**`clock` and `random` are bound per Store (RT F-5).** A component reads time and entropy through host imports, so a simulated-clock *Adapter* cannot intercept them — which made every simulator trivially detectable and Gate 4's determinism claim false. The host now binds both imports per `Store` from the execution context (`Virtual` or `Real`), and links them only when the manifest declares `environment.inputs`. The WIT shape is unchanged; the linking is.

### 5.4 Tier 2 — sandboxed out-of-process sidecars

**When.** Radios needing USB/serial/HCI, native vendor SDKs, Home Assistant Python workers, Node protocol stacks, heavy media/AI libraries, remote edge nodes. Home Assistant itself proves the pattern for Matter and Z-Wave (separate servers) and supplies the cautionary case with its in-process Zigbee stack ([architecture](https://contributors.home-assistant.io/architecture/core/)).

**Process model.** The Tier 0 `runtime.process` Adapter spawns a sidecar under a dedicated unprivileged UID, applies the OS sandbox before `execve`, and speaks the Totem wire protocol over a Unix domain socket (QUIC + mTLS for remote edges). A crash, leak or spin affects only that process.

#### 5.4.1 Wire protocol options

| Option | Schema source | Transports | Language support | Streaming / backpressure | Maturity | Best use |
|---|---|---|---|---|---|---|
| **wRPC** | WIT, component-model value encoding | UDS, TCP, QUIC, WebTransport | Rust, Go, JavaScript bindings listed by the project | Native `stream`/`future` | Younger; fewer bindings | First-party sidecars, radios, remote edge |
| **Protobuf/gRPC** | `.proto` | UDS, TCP, HTTP/2 | Very broad | HTTP/2 flow control; bidirectional | Mature | Vendor SDKs, Python HA workers |
| **Framed CBOR** | CDDL ([RFC 8610](https://www.rfc-editor.org/rfc/rfc8610)) over CBOR ([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949)) | UDS, stdio | Any language with a CBOR library | Hand-rolled | Minimal dependencies; we own the bugs | Tiny sidecars, debugging, fallback |

Sources: [wRPC](https://github.com/bytecodealliance/wrpc), [gRPC](https://grpc.io/docs/).

**Decision for Phases 0–1: one encoding (XF-3).** The WIT operation set is normative — Tier 1 and Tier 2 speak one contract — and Tier 2 ships exactly one wire protocol: **framed canonical CBOR-RPC over a Unix domain socket**. wRPC is young, gRPC would bring a second schema source, and a two-person team cannot keep three encodings semantically identical. wRPC and a gRPC Adapter stay available to later phases behind the same conformance suite, which sends the same Events, requests and stream frames over every supported encoding so semantics cannot drift. The Phase 0 spike measures the CBOR path with a Python peer and a Node peer.


#### 5.4.2 OS confinement matrix

| Control | Linux (default appliance) | macOS (best effort) | OCI/runc (optional) | gVisor (optional) | Firecracker (optional) |
|---|---|---|---|---|---|
| Address space | Per-process | Per-process | Container | User-space kernel | MicroVM |
| Filesystem | Landlock + mount namespace + `pivot_root` + read-only root | App Sandbox entitlements; Seatbelt profile | Mount namespace, read-only root | Virtual filesystem via gofer | Block device / virtio |
| Syscalls | seccomp-bpf allowlist | Seatbelt profile (undocumented mechanism) | seccomp profile | Reimplemented syscall surface | Minimal VMM + jailer seccomp |
| Network | Network namespace + Landlock network rules + egress proxy | Network entitlements + proxy | Network namespace | Virtual netstack | virtio-net |
| Devices | Device cgroup + broker byte pipe; no raw `/dev` glob, no character-device descriptor passing | IOKit entitlements | Device cgroup | Virtual devices | PCI passthrough |
| CPU/memory | cgroups v2 `cpu.max`, `memory.max`, `memory.high`, `pids.max` | `setrlimit` + `taskpolicy` (weaker) | cgroups | cgroups | VM size |
| Privilege | User namespace, `no_new_privs`, drop all caps, non-dumpable | Unprivileged user, hardened runtime | User namespace, caps drop | No caps | Jailer drops privileges |
| Strength | Strong, mature | Medium/weak for adversarial code | Strong | Stronger against kernel bugs | Strongest; heaviest |
| Cost | Low | Low | Low | I/O and syscall overhead | ~125 ms boot, ~5 MiB VMM overhead (published figures) |
| Verdict | **Default for the appliance** | Development/desktop only; **not a boundary for untrusted Tier 2** | Packaging option | High-risk radio/HA workers | Multi-tenant cloud/edge, not a home hub |

Sources: [Landlock](https://docs.kernel.org/userspace-api/landlock.html), [seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html), [namespaces(7)](https://man7.org/linux/man-pages/man7/namespaces.7.html), [cgroups v2](https://docs.kernel.org/admin-guide/cgroup-v2.html), [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html), [bubblewrap](https://github.com/containers/bubblewrap), [OCI runtime spec](https://github.com/opencontainers/runtime-spec), [gVisor](https://gvisor.dev/docs/architecture_guide/security/), [Firecracker](https://firecracker-microvm.github.io/) and its [NSDI '20 paper](https://www.usenix.org/system/files/nsdi20-paper-agache.pdf), [Apple App Sandbox](https://developer.apple.com/documentation/security/app_sandbox).

**Linux sequence (recommended):**

1. `clone3` with user, mount, PID, network, IPC, UTS and cgroup namespaces; map the Adapter UID/GID to an unprivileged range.
2. `pivot_root` into an empty read-only root holding only the sidecar and its libraries; mount a writable state directory only if granted.
3. Drop all capabilities; `setresuid`/`setresgid`; `PR_SET_NO_NEW_PRIVS`; `PR_SET_DUMPABLE=0`.
4. Apply Landlock: read/execute the runtime, read-write only the granted state directory, no ambient network except granted ports. Landlock is stackable, unprivileged and irreversible; TCP network rules need a recent Landlock ABI (4 or later). Query the ABI at start and **fail closed**: if the kernel cannot enforce the network rules the manifest needs, the sidecar either gets a network namespace whose only route is the egress chokepoint or does not start (`FailClosed::LandlockTooOld`). "Query and degrade" would be fail-open (RT F-3).
5. Install a seccomp default-deny allowlist — allow `read`, `write`, `close`, `futex`, `clock_gettime`, `epoll_wait`, `recvmsg`, `sendmsg`, `mmap`, `munmap`, `brk`, `mprotect`, `rt_sigreturn`, `exit`, `exit_group`; deny `execve`, `execveat`, `ptrace`, `bpf`, `mount`, `unshare`, `setns`, `keyctl`, `add_key`, `open_by_handle_at`, `process_vm_readv`, `process_vm_writev`, `perf_event_open`, `userfaultfd`, `io_uring_setup` if unused, `reboot`, `kexec_load`, `init_module`, `finit_module`. Seccomp cannot inspect pointer arguments, so path policy belongs to Landlock. It *can* filter scalar arguments, and the `ioctl` request number is one: `ioctl` is absent from the default allowlist, and where a descriptor must be passed the filter allows only `TCGETS`, `TCSETS`, `TCFLSH`, `FIONREAD` and `TIOCOUTQ` and explicitly denies `TIOCSETD`, `TIOCSTI`, `TIOCLINUX`, `TIOCSSERIAL`, `TIOCNXCL`, `TIOCGPTN` and `TIOCSPTLCK` ([ioctl_tty(2)](https://man7.org/linux/man-pages/man2/ioctl_tty.2.html)).
6. Apply cgroup v2 limits: `memory.high` ≈ 1.2× budget, `memory.max` ≈ 1.5× budget, `memory.oom.group=1`, `pids.max`, `cpu.max`, optional `io.max`.
7. `execve` the sidecar, passing only the wire-protocol socket and, for hardware, a byte-pipe socket to the transport broker — never a character-device descriptor.

**Device access: a byte pipe, never a character-device descriptor (RT F-3).** The earlier draft passed an already-open tty with `SCM_RIGHTS`. That defeats the confinement around it: Landlock binds paths at `open` time and is inert on an already-open descriptor; the device cgroup gates `open`, not later operations; and one numeric `ioctl` (`TIOCSETD` with the Bluetooth HCI line discipline) turns any granted tty into a Bluetooth controller with no BLE Grant and no broker filter. Other requests inject console input, drop exclusive access or toggle the modem lines that reset downstream hardware. So a Tier 2 **`transport.serial` broker** (own UID, no new privileges, non-dumpable, exclusive open) owns the tty, and the radio sidecar receives a `SOCK_SEQPACKET` byte pipe ([unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html)). `ioctl` then disappears from the sidecar's seccomp allowlist entirely. The cost is one local socket hop, tens to hundreds of microseconds by the table in §5.5 — irrelevant at serial speeds. Where a library truly needs a descriptor, the seccomp `ioctl` request-number allowlist in step 5 applies and the Grant is tied to exact device identity.


**macOS honesty.** App Sandbox is entitlement-based and kernel-enforced; the Seatbelt profile language is not a documented stable API (*inferred*); there are no cgroups. macOS is for development and desktop; untrusted Tier 2 sidecars are not a security boundary there — run untrusted Adapters as Tier 1 or on a remote Linux edge.

#### 5.4.3 Handshake, lifecycle, remote edges

```text
sidecar -> host: Hello {
  protocol: "totem.wire/1",
  adapter_id, manifest_hash, runtime, nonce,
  requested_capabilities: [...]
}
host -> sidecar: Welcome {
  generation, grant_token, limits,
  granted_capabilities: [...]
}
```

The host verifies the signed manifest, its hash, the Adapter id and the grant token before `Welcome`. Local peers are identified with `SO_PEERCRED`; remote peers use QUIC + mTLS with short-lived certificates ([RFC 9000](https://www.rfc-editor.org/rfc/rfc9000), [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001), [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)). Large payloads use a shared-memory channel or separate stream. A sidecar receives a scoped lease or a brokered connection handle; only a declared direct-secret radio sidecar with no network route is ever handed key material (§5.8).

Lifecycle: activate → healthy → degraded → restarting → failed, with exponential backoff and a circuit breaker (for example five crashes in 60 seconds trips to failed). Every transition is a lifecycle Event; owned Things become unavailable after the flap-damping grace window (§4.5). Remote edge (deferred to a later phase): the same wire protocol, local-first, **one authority epoch per Thing**, clock sync, and offline queueing of `comfort` requests only (§3.3.4) — implemented as a **Federation Adapter** that maps Paths between buses, with no new core primitive.

### 5.5 Hardware budgets (*all estimates; measure before locking defaults*)

Platform facts: Raspberry Pi 4 — quad Cortex-A72, 1/2/4/8 GB ([specs](https://www.raspberrypi.com/products/raspberry-pi-4-model-b/specifications/)); Raspberry Pi 5 — quad Cortex-A76 at 2.4 GHz, up to 16 GB ([product page](https://www.raspberrypi.com/products/raspberry-pi-5/)); Intel N100 — 4 cores/4 threads, 6 W, up to 16 GB ([Intel ARK](https://www.intel.com/content/www/us/en/products/sku/231803/intel-processor-n100-6m-cache-up-to-3-40-ghz/specifications.html)).

The cross-family critique found three liabilities the earlier budget did not count: event-feed and bus buffers, the real size of a hosted Home Assistant worker, and storage latency on microSD cards (XF-1.6). All three are now in the tables.

| Unit | Steady RSS (*estimated*) | Basis |
|---|---|---|
| `totem-core` + `totemd` shell, no Adapters | 22–35 MB | Runtime, bus, path index, Schema registry, grant cache; no storage |
| Event feed and bus buffers | **Capped: 32 MiB aggregate on 2 GB boards, 64 MiB on 4–8 GB** | A global cap, in addition to per-subscriber caps (§6.4). Uncapped, 20–30 slow dashboards at 8 MiB each could reach 200–350 MB (*reviewer estimate*) |
| Wasmtime engine + shared code cache | 10–20 MB | Precompiled; no JIT at runtime |
| Tier 1 Adapter, compiled guest, typical | 3–6 MB | 1–4 MiB linear memory, 512 KiB stack |
| Tier 1 Adapter, compiled guest, heavy | 8–16 MB | Up to the 16 MiB store limit |
| Tier 1 Adapter, embedded-interpreter guest | 15–45 MB | Interpreter in linear memory (*reviewer estimate*) |
| Tier 2 Rust sidecar (radio, vault, broker, serial broker) | 6–18 MB each (12–30 MB with a native USB stack) | Async runtime + driver |
| Tier 2 Node protocol stack | 100–180 MB | A Zigbee-over-MQTT bridge around 130 MB and a Z-Wave server around 150 MB (*reviewer estimates; to be measured*). Minimal child bridges are reported far smaller ([Homebridge](https://github.com/homebridge/homebridge/wiki/Child-Bridges)) |
| Tier 2 Matter server | ~100 MB | *Reviewer estimate; to be measured* |
| Tier 2 Home Assistant real-core Python worker | **250–450 MB per worker** | Interpreter, the hub core and a normal dependency set (*reviewer estimate*). Earlier estimates in the three proposals (35–250 MB) are treated as too low until measured |
| Tier 2 native media/AI | 100–500 MB | Transcode/vision/inference-class workloads |
| SQLite `EventSink` + `CommitStore` | 10–30 MB + page cache | Optional |
| OS + base services | 120–250 MB (Pi); 200–400 MB (N100) | Filesystem cache is reclaimable |

| Path | p50 (*est.*) | p99 (*est.*) |
|---|---|---|
| Tier 0 direct trait call | 20–80 ns | 0.2–0.5 µs |
| Tier 1 scalar call | 0.1–0.5 µs | 1–2 µs |
| Tier 1 record/CBOR call | 1–5 µs | 10–20 µs |
| Core event dispatch (grant check + route match + fan-out) | 0.1–0.5 ms | 0.5–1.5 ms at 100 devices; 2–5 ms at 500 |
| Framed CBOR over UDS | 30–100 µs | 250–800 µs |
| wRPC over UDS | 40–150 µs | 300–1,000 µs |
| gRPC over UDS | 80–250 µs | 600–1,500 µs |
| QUIC + mTLS over LAN | 0.5–3 ms | 5–10 ms |
| WASM hot reload | 2–10 ms | 30 ms |
| Tier 2 restart | 20–500 ms | 2 s |
| Cold start: WASM / Rust sidecar / Node / Python | 3–20 ms / 10–50 ms / 150–500 ms / 80–400 ms | 50 ms / 100 ms / 1 s / 1.5 s |
| mDNS / SSDP discovery | 1–5 s / 1–3 s | 10 s / 5 s |

**Target to benchmark, not a claim:** p99 Safety-lane delivery under 50 ms with 10,000 telemetry Events/s across 100 routes. If it fails, the lane model needs rework before launch.

Profiles (*estimates*): a 100-device home has about 15 compiled Tier 1 Adapters, a Rust Zigbee sidecar and a Node Z-Wave server; a 500-device power-user home has about 40 Tier 1 Adapters, two Rust radios, two Node stacks and a native media worker.

| Profile | Core + engine | Feed cap | Tier 1 | Tier 2 | OS + cache | Total without Home Assistant workers | With hosted Home Assistant workers |
|---|---|---|---|---|---|---|---|
| 100-device home | 45 MB | 32 MB | 75 MB + 25 MB headroom | 15 + 150 + vault/broker/serial brokers 30 = 195 MB | 200 MB | **≈ 0.57 GB** | + one worker: **≈ 0.8–1.0 GB** |
| 500-device power user | 55 MB | 64 MB | 240 MB + 60 MB headroom | 36 + 280 + 250 + 40 = 606 MB | 300 MB | **≈ 1.33 GB** | + three workers and a Matter server: **≈ 2.2–2.8 GB** |

| Platform | RAM | Native-Adapter ceiling (*estimated*) | Hosted Home Assistant workers | Interpreter guests | Feed cap / per subscriber | `total_memories` | `max_memory_size` |
|---|---|---|---|---|---|---:|---:|
| Pi 4 | 2 GB | 150 devices, 1–2 Tier 2 protocol workers | **Unsupported** (installer refuses) | Discouraged; at most 2 | 32 MiB / 1 MiB | 64 | 16 MiB |
| Pi 4 | 4 GB | 300 devices, 4 Tier 2 workers | 1–2 workers | Small quota | 64 MiB / 2 MiB | 96 | 24 MiB |
| Pi 5 | 4 GB | 400 devices, 5 Tier 2 workers | 1–2 workers | Small quota | 64 MiB / 2 MiB | 128 | 32 MiB |
| Pi 5 | 8 GB | 800 devices, 8 Tier 2 workers | 3–4 workers (power users) | Allowed | 64 MiB / 2 MiB | 192 | 32 MiB |
| N100 | 8 GB | 800 devices, 10 Tier 2 workers | 3–4 workers | Allowed | 64 MiB / 2 MiB | 256 | 32 MiB |
| N100 | 16 GB | 1,500 devices or multi-site, 16 Tier 2 workers | As needed | Allowed | 128 MiB / up to 8 MiB | 512 | 64 MiB |

- **Three conflicting custom integrations, a Matter server, a Z-Wave server and a Zigbee bridge can exceed 1.5 GB before `totemd` or the OS are counted** (*reviewer estimate*). That is an out-of-memory kill on a 2 GB board and swap thrash on 4 GB, which is why the installer enforces the worker column instead of printing a warning.
- Tier 2 `memory.max` ≈ 1.5× measured RSS on every platform (`memory.high` ≈ 1.2×); an out-of-memory kill is a controlled restart, not a hub outage. Two-generation hot-reload headroom is a checked invariant (§5.3).
- **Storage.** Event history, Flow checkpoints, audit and Adapter cursors on a microSD card produce fsync latency spikes and flash wear. Every synchronous write runs on a dedicated OS writer thread, commits are grouped, the `EventSink` is asynchronous and may drop, and nothing on the Safety lane waits for a disk. The installer recommends an SSD or eMMC for `standard`, and a high-endurance card otherwise.
- Budgets live in the platform profile, not in each Adapter, and CI benchmarks on Pi 4 2 GB, Pi 5 8 GB and N100 8 GB fail on RSS or latency regression.

### 5.6 Host-brokered hardware and LAN access

#### 5.6.1 The Transport Adapter stack

```text
Flow / flow-engine Adapter
        │  events, requests
        ▼
Thing Adapter (Tier 1)                 e.g. light.dimmable, sensor.temperature
        │  schemas, child paths
        ▼
Protocol Adapter (Tier 1 or 2)         e.g. hue-protocol, zigbee-device, zwave-device
        │  typed frames
        ▼
Transport Adapter (Tier 2)             e.g. transport.serial, transport.ble, transport.tcp,
        │  OS handles, fds, sockets    transport.mdns, radio.zigbee, radio.matter
        ▼
OS / radio / LAN
```

This is Principle 2 made concrete: the Transport Adapter owns the OS resource and its Grant; the Protocol Adapter owns protocol state; the Thing Adapter owns user-facing Schemas; the Flow sees only Events.

#### 5.6.2 USB and serial

```toml
[grants.sandbox.serial]
match = [
  { vid = "10C4", pid = "EA60", serial = "<serial>" },
  { by-id = "/dev/serial/by-id/usb-<vendor>_<product>_<serial>-if00-port0" }
]
```

A serial Transport Adapter declares **exact device identity, not a path glob**. Linux exposes stable by-id links through udev ([udev(7)](https://man7.org/linux/man-pages/man7/udev.7.html)); the Adapter resolves and verifies VID/PID/serial before opening. The `transport.serial` broker opens the device once, holds it exclusively, exposes a byte pipe, and binds the Grant to the identity; replacing the device mints a new identity so an old Grant never silently transfers. VID/PID alone is not enough — the manifest documentation of the incumbent warns that `10C4:EA60` is any CP2102-class bridge chip ([HA manifest docs](https://developers.home-assistant.io/docs/creating_integration_manifest/)) — so require serial or by-id for shared-chip families.

#### 5.6.3 BLE

A BLE Transport Adapter owns the host controller (BlueZ on Linux, CoreBluetooth on macOS) and exposes a filtered central/proxy service: Adapters declare service UUIDs, service-data UUIDs, manufacturer id, manufacturer-data prefix, local name and connectable requirements; the broker delivers only matching advertisements or GATT handles. BLE addresses may be randomized, so a MAC Grant is a hint, not an identity (*inferred from BLE privacy practice*). Bond keys stay with the broker or radio sidecar. ESPHome Bluetooth proxies are consumed as another Transport Adapter, so the Adapter sees one BLE namespace ([Bluetooth proxy](https://esphome.io/components/bluetooth_proxy.html)).

#### 5.6.4 mDNS, SSDP and DHCP discovery — declarative and pre-code

The broker reads only Adapter manifests, evaluates matchers, and emits an ephemeral `discovery.candidate` Event. **The candidate Adapter is not instantiated until a user or policy approves it.**

| Transport | Manifest matchers | Broker action | Adapter receives |
|---|---|---|---|
| mDNS/DNS-SD ([RFC 6762](https://www.rfc-editor.org/rfc/rfc6762), [RFC 6763](https://www.rfc-editor.org/rfc/rfc6763)) | Service type, name pattern, property filters | Browse, parse, match | Candidate: service type, an opaque `service-handle`, redacted TXT (never a host string) |
| SSDP ([UPnP](https://openconnectivity.org/developer/specifications/upnp-resources/upnp/)) | `st`, `usn`, `server`, `ext`, description fields | Search and listen only; the description fetch is delegated to the confined `discovery.fetch` parser (below) | Candidate: headers and selected fields |
| DHCP ([RFC 2131](https://www.rfc-editor.org/rfc/rfc2131)) | Hostname pattern, MAC prefix | Read lease events | Candidate: hostname, MAC prefix (a hint, never identity), an opaque `service-handle` |
| USB | `vid`, `pid`, `serial`, `manufacturer`, `description`, `by-id` | Enumerate, match | Device handle, never a raw path |
| BLE | Service UUID, service-data UUID, manufacturer id/data prefix, local name, connectable | Scan/aggregate host controller + proxies | Advertisement or GATT handle |
| Matter/Thread | `_matter._tcp`, discriminator, VID/PID; `_meshcop._udp` | mDNS + IPv6; commissioning lookup ([border router](https://openthread.io/guides/border-router)) | Commissioning handle or border-router record |

Rules: candidates are untrusted input — never auto-grant on a string match; verify identity by connecting and checking the expected certificate, serial, model or challenge before exposing a Thing; rate-limit and de-duplicate (spoofing is cheap); candidate Events use an `ephemeral` Schema so Sink and LLM Adapters never receive them; no candidate history by default (an explicit discovery-log Sink with its own Grant if the user wants one).

Hardening added to discovery (XF-2.2, RT F-3):

- **A discovered host is a handle, not a string.** The discovery broker mints an opaque `service-handle` bound to the *validated* address, port and (where one exists) the device's cryptographic identity. The socket and HTTP imports accept only handles; there is no `connect(host: string)` in the contract (§5.8). Without this, a Tier 1 Adapter could read an attacker's advertised host from mDNS and present its sealed bridge credential to the attacker's machine.
- **The description fetch is not done by a privileged broker.** A rogue device on a guest network can multicast an SSDP notification whose `LOCATION` points at loopback or at a document designed to exhaust or exfiltrate through an XML parser. Fetching is delegated to **`discovery.fetch`**, an unprivileged Tier 2 parser with no route except private and link-local addresses. It requires the `LOCATION` host to equal the packet's source address, refuses loopback and metadata addresses, caps the body at 64 KiB, rejects any document type declaration or external entity, and has a short timeout.
- **A MAC address is a weak hint.** It is trivially spoofed on Wi-Fi and Ethernet. Auto-trust requires cryptographic device identity: a pinned TLS public key, a Matter device attestation certificate, or a HomeKit long-term key. A plain-HTTP LAN device is labelled `unauthenticated` and is never auto-trusted.
- **Hostile-name corpus.** The matcher tests include wildcard and confusable names (`*.example.com.evil.example`, `*`, `*.*.example.com`, IDNA look-alikes and trailing-dot variants).

#### 5.6.5 LAN sockets, HTTP and TLS: host-brokered by default

Tier 1 Adapters never get `wasi:sockets` and never carry a TLS stack. They get host-brokered imports, and every one of them names its destination by an opaque handle:

| Import | Destination | What the guest supplies | What the host owns |
|---|---|---|---|
| `net-http` | A `host-id` from the manifest (internet, exact FQDN) or a `service-handle` (LAN) | Method, typed relative path segments, typed query, body | Request line, every header, TLS, redirects (off), response filtering |
| `net-socket` | A `service-handle` only | Bytes | The socket; byte and rate quotas |
| `net-ws` | A `host-id` and a typed relative path | Text or binary frames | The socket and the handshake |
| `net-mqtt` | A broker handle | Topics inside the granted filter, payloads | The broker connection and its credential |
| `broker` | A typed `(operation, instance, args)` | Nothing URL-shaped | The upstream credential, URL construction, the call itself |

**One default, stated once (XF-1.5, RT-2.6).** The earlier drafts contradicted each other: one made an opaque `CONNECT`-style byte tunnel the default for cloud accounts (so the guest holds TLS and the token), the other required a broker that parses methods and paths and injects short-lived credentials. Both cannot be true, and an installer would pick whichever was easier. The decision:

- **Default for third-party cloud Adapters: brokered.** The Adapter imports `broker` and never sees a credential ([security-model.md](./security-model.md) §3.5). Uncredentialed traffic goes through `net-http` with TLS terminated by the `net.egress` process.
- **Raw byte tunnels are a named capability, not a fallback.** `credential_holding = true` is available only to vetted Tier 2 processes, requires per-credential owner consent on a screen that says the Adapter can read and copy a token for that account, and is never selected silently because a vendor lacks broker support.
- **`net.egress` and `auth.broker` are separate processes from `totemd`.** Both link the same `totem-egress` policy library and both must pass the same hostile-input corpus. Plaintext and injected credentials therefore exist in those processes and never in the core's address space. (Phase 0 may run uncredentialed `net.egress` in-process while there are no credentials to protect; it moves out before `auth.broker` ships.)

Egress policy is default-deny, exact hosts, resolve-all then classify, connect to the validated address, no redirects; the full firewall — IPv4-mapped and NAT64 unwrapping, metadata addresses denied in both zones, the redirect and reflection defences, version-bound destination closure and taint metering — is specified in [security-model.md](./security-model.md) §4. Ingress is also brokered: a host `ingress` Adapter owns the listening socket, maps an unguessable per-Adapter path plus HMAC to an Event, and never lets a Tier 1 Adapter listen directly.

#### 5.6.6 Matter, Thread, Zigbee and Z-Wave

| Radio | Tier 2 owner | Key material | Child Adapters | Notes |
|---|---|---|---|---|
| Zigbee | Coordinator sidecar over `transport.serial` | Network key in sidecar sealed store | Per-device Thing Adapters (Tier 1) | `permit_join` is a request Event with a deadline and a Grant |
| Z-Wave | Serial sidecar | S2 keys in sidecar sealed store | Per-device Thing Adapters (Tier 1) | Same request/grant pattern |
| Thread | Border-router/RCP sidecar | Thread dataset in sidecar sealed store | Border-router and device Adapters | mDNS/SRP, IPv6, NAT64; multicast granted only for the radio |
| Matter | Fabric/controller sidecar | Fabric credentials in sidecar sealed store | Cluster/endpoint Adapters | One fabric authority per site |
| BLE | Tier 2 controller broker | Bond keys in the broker's sealed store | GATT Thing Adapters (Tier 1) | Proxies aggregate into the same broker |

### 5.7 Principle 8 at the hardware floor: what is honoured, what is tense

**Baseline honoured:** the core stores nothing and links no secret type; Adapters hold the secure connections; history exists only if an `EventSink` is installed.

| Tension | Options | Decision in this draft |
|---|---|---|
| **A. A shared broker sees more than "nothing"** (discovery metadata, device handles) | (1) one stateless Transport Adapter per transport; (2) a per-Adapter helper process that opens only its granted device; (3) hybrid | **Hybrid, out of process.** A stateless discovery broker emits ephemeral candidates; per-transport Tier 2 brokers hold devices. No storage, no logging by default, manifest-only matchers; the core gains only a generic "pass this handle" mechanism |
| **B. Host-terminated TLS sees plaintext** | (1) guest-held tunnel; (2) host-terminated TLS in a process that is not the core; (3) per-Adapter network namespace | **(2) by default**, in `net.egress`/`auth.broker`, so the *core* still sees nothing. (1) only as the explicit `credential_holding` capability. This trades "nobody but the Adapter sees plaintext" for "an untrusted Adapter never holds a credential" — the right trade against a malicious update, and a real tension with the letter of Principle 8 (§8.1) |
| **C. The vault and broker were Tier 0** | In-process; separate process | **Separate Tier 2 processes, always** (dedicated UID, non-dumpable, peer-credential authentication). A Tier 0 vault shares `totemd`'s address space, so a compromised core would read every key. A CI dependency check fails the build if a crate naming `SecretBytes` or `RefreshToken` is linked into `totemd` (RT-2.1) |
| **D. Radio keys and boards without a hardware root** | Sidecar sealed store wrapped by the vault; passphrase at boot; persisted passphrase | **Sealed by the vault where a TPM or secure element exists.** Where none exists the install runs a `NoSealedSecrets` profile: no local secrets at rest, radios re-pair after a restart, and the UI says credentials are not protected against disk theft. A persisted passphrase is never used and never called a vault |
| **E. Discovery is knowledge** | No discovery; manifest-only matching; full packet capture (reject) | Manifest-only, ephemeral candidates, redaction, no history, no LLM delivery |
| **F. Removability** | — | Removing a Transport Adapter breaks its dependants, not the core; the supervisor surfaces the missing dependency as a lifecycle Event and a local CLI/console recovery path remains |

**The honest statement of what "the server knows nothing" means at this floor:** the `totem-core` crate, the `totemd` process and the registry hold no secret bytes and no long-lived grant. An Adapter the owner installed may hold a credential; the UI names every one of them, and the owner can remove it. A live root on the host can read any *unsealed* secret in the vault or broker process; hardware sealing protects secrets at rest and off the device, not against a live root.

### 5.8 WIT contract sketch: `totem:adapter@1.0.0`

A clean-room sketch, not compiled: capability-only imports, a unified push/poll/command export surface, optional interfaces linked only when granted. Five things changed in hardening and are visible in the types: emitters cannot write causality; deadlines are mandatory; there is no URL, no free header and no host string anywhere; secrets are *used*, never *read*; and no world imports both secrets and general network access.

```toml
[adapter]
id = "org.example.hue"
version = "1.0.0"
api = "totem:adapter@1.0.0"
tier = "wasm"                 # wasm | process | static
guest_class = "compiled"      # compiled | embedded-interpreter
entry = "hue.wasm"            # or argv for process
world = "adapter-lan"

[provides]
schemas = ["std.dimmer@1", "std.color@1"]

[grants.bus]
emit = ["/house/hall/**"]
request = ["/house/hall/**"]
subscribe = ["/house/hall/**"]

[grants.sandbox]
discovery = [{ kind = "mdns", service = "_hue._tcp.local." }]
lan = [{ service = "_hue._tcp.local.", require_identity = "tls-spki" }]   # a handle, never a CIDR
storage = { namespace = "self", quota-mb = 16 }

[environment]
inputs = ["clock"]            # clock | random | locale ; undeclared inputs are not linked

[sandbox.limits]
memory-mb = 16
fuel-per-call = 50_000_000
epoch-ms = 50
http-egress-bytes-per-minute = 1_000_000
private-bytes-per-day = 32768     # taint budget; raising it is an owner-approved widening
log-bytes-per-day = 262144
max-instances = 4
```

```wit
package totem:adapter@1.0.0;

interface types {
    type id = string;
    type cbor = list<u8>;

    enum quality { good, stale, assumed, estimated, substituted, bad }
    enum trust { owner, household, verified, external, adversarial }

    /// What a guest may put on the bus. There is no trace, hop, actor,
    /// provenance, trust or bus time here: the host stamps those.
    record event-draft {
        thing: id,
        slot: option<string>,
        schema: string,
        source-at-ms: option<u64>,     // untrusted metadata, never used for ordering
        payload: cbor,
        caused-by: option<id>,
        correlation-id: option<string>,
        quality: quality,
    }

    /// What a guest receives: a read-only view stamped by the host.
    record event {
        id: id,
        thing: id,
        path: string,
        schema: string,
        bus-time-ms: u64,
        payload: cbor,
        caused-by: option<id>,
        trust: trust,                  // clamped by the bus
        self-induced: option<id>,      // a recent command to this Thing explains it
        quality: quality,
    }

    record request {
        id: id,
        thing: id,
        slot: option<string>,
        schema: string,
        payload: cbor,
        correlation-id: string,
        deadline-ms: u64,              // mandatory; expired requests are never delivered
        authority-epoch: u64,
        trust: trust,
    }

    variant emission {
        emitted-event(event-draft),
        emitted-request(event-draft),
        accepted(string),              // correlation id
        rejected(string),
    }

    /// Deliberately coarse. Upstream text is never echoed to the guest.
    enum error { denied, invalid, unavailable, timeout, rate-limited, failed }

    record config { schema: string, payload: cbor }   // validated against a declared Schema
    record health { state: string, detail: option<string> }
    record secret-lease { handle: string, expires-at-ms: u64 }
    record actuation-record { transitions-in-window: u32, on-since-ms: option<u64>, last-transition-ms: u64 }
}

interface host {
    use types.{event, event-draft, emission, error, id};

    emit: func(ev: event-draft) -> result<_, error>;
    request: func(req: event-draft, deadline-ms: u64) -> result<_, error>;
    poll-events: func(max: u32) -> result<list<event>, error>;
    thing-id: func(path: string) -> result<id, error>;
    /// Metered: becomes a log.entry@1 Event with a token bucket, size cap and daily byte cap.
    log-entry: func(level: string, message: string) -> result<_, error>;
}

interface lifecycle {
    use types.{event, request, emission, error, health, config, actuation-record};

    activate: func(cfg: config) -> result<_, error>;
    on-event: func(ev: event) -> result<list<emission>, error>;      // push input
    poll: func(bus-time-ms: u64) -> result<list<emission>, error>;   // pull input
    on-request: func(req: request) -> result<list<emission>, error>; // command
    health: func() -> health;
    /// Required when the manifest declares an [interlock] for a safety action.
    actuation-state: func(thing: string) -> option<actuation-record>;
    deactivate: func();
}

/// Linked only if the manifest declares the input; bound per Store (virtual or real).
interface clock { now-ms: func() -> u64; monotonic-ms: func() -> u64; }
interface random { bytes: func(n: u32) -> list<u8>; }

interface discovery {
    use types.{error};

    /// Opaque, minted by the discovery broker, bound to a validated address and identity.
    resource service-handle { kind: func() -> string; }

    record candidate {
        kind: string,
        properties: list<tuple<string, string>>,   // redacted; attacker-controlled text
    }

    candidates: func() -> result<list<tuple<candidate, service-handle>>, error>;
}

interface net-http {
    use types.{error};
    use discovery.{service-handle};

    enum method { get, head, post, put, patch, delete }
    variant destination { internet(string), lan(borrow<service-handle>) }  // string = host-id from the manifest

    record http-request {
        dest: destination,
        method: method,
        path: list<string>,                        // typed segments; no scheme, authority or dots
        query: list<tuple<string, string>>,        // keys from the declared operation only
        content-type: option<string>,              // from a closed list
        body: option<list<u8>>,
        timeout-ms: u64,
    }

    record http-response {
        status: u16,
        content-type: option<string>,
        body: list<u8>,                            // bounded; no Location, Set-Cookie or WWW-Authenticate
    }

    request: func(req: http-request) -> result<http-response, error>;
}

interface net-socket {
    use types.{error};
    use discovery.{service-handle};

    resource socket {
        send: func(bytes: list<u8>) -> result<u32, error>;
        recv: func(max-bytes: u32) -> result<list<u8>, error>;
        close: func();
    }

    connect: func(svc: borrow<service-handle>) -> result<socket, error>;   // no host string exists
}

interface net-ws {
    use types.{error};
    resource ws {
        send-text: func(text: string) -> result<_, error>;
        recv-text: func() -> result<string, error>;
        close: func();
    }
    connect: func(host-id: string, path: list<string>) -> result<ws, error>;
}

interface net-mqtt {
    use types.{error};
    record message { topic: string, payload: list<u8>, retain: bool }
    resource mqtt {
        publish: func(topic: string, payload: list<u8>, retain: bool) -> result<_, error>;
        poll: func(max: u32) -> result<list<message>, error>;
        close: func();
    }
    connect: func(broker-handle: string) -> result<mqtt, error>;   // the host holds the credential
}

/// Credentialed upstream calls. The guest names an operation; the broker builds the URL.
interface broker {
    use types.{cbor, error};
    record brokered-call {
        delegation: string,      // opaque DelegationId, resolved on the broker's side
        operation: string,       // an id from the reviewed operation registry
        instance: string,        // bound to this Adapter's own Thing at grant time
        args: cbor,              // schema-checked; never a path, query or header
        deadline-ms: u64,
    }
    call: func(c: brokered-call) -> result<cbor, error>;   // typed result; never a token or raw body
}

/// Secrets are used, never read. There is no function that returns key bytes.
interface secrets {
    use types.{error, secret-lease};
    use discovery.{service-handle};
    use net-socket.{socket};

    enum secret-op { hmac-sha256, aead-seal, aead-open, sign, verify, basic-auth }

    lease: func(handle: string) -> result<secret-lease, error>;
    use-secret: func(lease: secret-lease, op: secret-op, input: list<u8>) -> result<list<u8>, error>;
    /// A host-owned socket already authenticated to exactly this device.
    bind-transport: func(lease: secret-lease, svc: borrow<service-handle>) -> result<socket, error>;
}

interface serial {
    use types.{error};
    /// A byte pipe to the transport.serial broker; never a tty descriptor.
    resource port {
        read: func(max-bytes: u32) -> result<list<u8>, error>;
        write: func(bytes: list<u8>) -> result<u32, error>;
        flush: func() -> result<_, error>;
        set-line: func(baud: u32, data-bits: u8, parity: string, stop-bits: u8) -> result<_, error>;
    }
    open-granted: func(handle: string) -> result<port, error>;
}

interface storage {
    use types.{error};
    get: func(key: string) -> result<option<list<u8>>, error>;
    put: func(key: string, value: list<u8>) -> result<_, error>;
    delete: func(key: string) -> result<_, error>;
    list-keys: func(prefix: string) -> result<list<string>, error>;
}

world adapter-core { import host; export lifecycle; }

/// Cloud Adapters: network, no secrets.
world adapter-internet { import host; import net-http; import net-ws; import net-mqtt; import broker; export lifecycle; }

/// Local devices without stored secrets.
world adapter-lan { import host; import discovery; import net-http; import net-socket; export lifecycle; }

/// Local devices that need a stored secret: secrets, and a transport bound to one device. No general network.
world adapter-local-secret { import host; import discovery; import secrets; export lifecycle; }

world adapter-hardware { import host; import serial; import discovery; export lifecycle; }
```

- **Capability-only imports in practice.** WIT cannot say "import this only if granted", so the host builds a `Linker` containing only the interfaces named in the manifest's Grants; a component importing an ungranted interface fails instantiation. No `wasi:filesystem`, `wasi:sockets`, `wasi:cli` or environment is ever linked; `clock` and `random` are added only when declared.
- **The exfiltration triangle is a type-level split.** No world contains both `secrets` and a general `net-*` import, and the linker refuses a component that imports both. The earlier sketch bundled them in one world and separated them only with a manifest rule (RT-2.2).
- **No URL anywhere.** `net-http` takes a destination handle, a method enum, typed path segments and typed query keys. There is no place to write `https://pinned@169.254.169.254/`, a `Host` header, `Transfer-Encoding` or a redirect target, so those classes of confusion have nothing to parse (RT-2.4).
- **Push/poll/command.** `on-event`, `poll` and `on-request` all return `list<emission>`, so an Adapter emits without a host callback. The WASI 0.3 native-stream variant is deferred (§7.3).
- **Why CBOR payloads.** WIT cannot express recursive dynamic types and Totem's Schemas are dynamic and versioned; canonical CBOR is validated against the Schema by the host, and typed guest bindings hide the bytes. Adapter configuration is a Schema-validated payload, not a free JSON string, so a parent cannot smuggle a child's authority through `config`.
- **Raw key bytes exist only in Tier 2.** A radio stack that genuinely needs key material in its own memory declares `secret_mode = "direct"`, runs as a Tier 2 sidecar whose network namespace has no route at all, and is subject to the routing rule in [security-model.md](./security-model.md) §3.6.
- **Lenses at the boundary.** A payload claiming `brightness@2` arriving at an `@1` Adapter is rejected unless a lens Adapter is part of the route — never a core special case.

| Opus / Neon term | Totem term | Use here |
|---|---|---|
| Their unit of extension | **Adapter** | Same unit; Totem always says Adapter |
| Tier 0 / Tier 3 static Rust | **Tier 0** | Vetted in-box Rust in the composition binary |
| Tier 1 WASM component | **Tier 1** | Wasmtime + WASI + WIT |
| Tier 2 process / sidecar | **Tier 2** | Sandboxed out-of-process Adapter |
| Host handle | **Adapter host API** | Same capability handle and Grants for every tier |
| Interface / Capability | **Schema** | Versioned payload shape |
| Property / Signal | **Event** with a retained Schema | State is derived from Events |
| Action / Command | **Request Event** | Correlation id + deadline; confirmation Event |
| PEP / policy | **Grant check** | Bus Paths + Schemas + sandbox capabilities |
| Principal / credential reference | **Path-backed principal + secret lease** | Secrets are leased, not embedded |


---


## 6. Clean-room OpenCode v2.4.1 pattern transfer (Principles 9, 11)

OpenCode (<https://github.com/anomalyco/opencode>, v2.4.1, MIT) is studied for *shapes*. Each pattern below is described in prose, cited by repo-relative path, and re-designed in original Rust. The Opus and Neon proposals already established the broad shape — one schema, generated clients, a Rust microkernel, event streaming, permissions, UI outside the core; this section turns six patterns into enforceable boundaries.

### 6.1 Every pattern lands in an Adapter or in tooling

| Pattern | Totem home | Does the core change? |
|---|---|---|
| Directed crate DAG | Workspace layout, `xtask`, CI | No |
| One schema → generated surfaces | `totem-schema`, `totem-protocol`, `totem-codegen` | No |
| High-throughput event streaming | `api.http` / `api.events` Adapter, not the bus | No; the bus already emits Events |
| Policy algebra | `totem-policy` library + `policy.rules` Adapter; core keeps a fail-closed enforcement port | At most a `PolicyPort`; decision record required |
| Catalog-as-data | Catalog Adapters + `totem-catalog` data crate | No |
| Server-driven UI + reverse client-Adapters | `api.ui` and `api.client-link` Adapters + generated clients | No |

| OpenCode pattern deliberately **not** transferred | Why | Totem replacement |
|---|---|---|
| Built-ins wired to a broad internal service graph (`packages/core/src/plugin/internal.ts`) | RULES.md rule 1: no private hooks | Every Adapter gets the same scoped `Host`; only the kernel is trusted |
| A shared runtime instance across extensions | Fine in one trust domain; unsafe across sandboxes | Adapters share only the WIT/wire contract and their Grants |
| Hooks that mutate a shared event object in place | Unsafe across isolation boundaries | Hooks return typed decisions — `Continue(patch)`, `Deny`, `Respond` — and the kernel applies them |
| "Sandboxed arbitrary JavaScript" claims | Its Code Mode deliberately runs a restricted interpreter (`packages/codemode/README.md`) | A restricted interpreter or a WASM component; containment is the execution environment's job |
| Privileged built-in UI | Violates Principles 1 and 9 | Built-in UI uses the same descriptor/panel APIs as third-party UI |

### 6.2 Directed Cargo crate DAG

What OpenCode enforces: runtime dependency direction Schema → Core and Protocol → Server; client code may depend on Schema and Protocol but never Core or Server; the SDK composes all layers (`AGENTS.md`). The rule is *tested*: a boundary test bundles each client entrypoint and asserts no core or server file is in the module graph (`packages/client/test/import-boundaries.test.ts`). The SDK executes the server's assembled router in memory with no listener (`packages/sdk/README.md`); one API definition feeds codegen and CI fails when generated output drifts (`packages/httpapi-codegen/README.md`).

*(Rendered & verified: [`diagrams/11-crate-dag.svg`](./diagrams/11-crate-dag.svg))*

```mermaid
flowchart LR
  S["totem-schema<br/>wire types only"]
  P["totem-protocol<br/>operation + event table"]
  C["totem-core<br/>path tree, bus, grant check, supervisor"]
  SV["totem-server<br/>assembles HTTP/SSE front-end"]
  CL["totem-client<br/>transport-agnostic generated client"]
  CH["totem-client-http<br/>network transport"]
  SDK["totem-sdk<br/>composition root"]
  CG["totem-codegen<br/>build-time emitters"]
  CAT["totem-catalog<br/>typed catalog data"]
  AD["Adapter crates"]
  S --> P
  S --> C
  P --> C
  C --> SV
  S --> CL
  P --> CL
  CL --> CH
  SV --> SDK
  CL --> SDK
  C --> SDK
  P --> CG
  S --> CAT
  CAT --> AD
```

| Crate | May depend on | Must not depend on | Notes |
|---|---|---|---|
| `totem-schema` | nothing (optional `serde`) | every other `totem-*` crate | `no_std` + `alloc` by default |
| `totem-protocol` | `totem-schema` | core, server, client | Pure data: operation table, event manifest, error codes, stability markers |
| `totem-core` | schema, protocol | server, client, sdk, **any Adapter crate** | Kernel only. No HTTP, no UI |
| `totem-server` | core, protocol | client, sdk | Assembly only: binds operations to handlers, owns the listener |
| `totem-client` | schema, protocol | core, server, sdk | Generated client over a `Transport` trait; `wasm32`-safe |
| `totem-client-http` | client + an HTTP stack | core, server | Keeps the client transport-free |
| `totem-sdk` | all of the above | nothing | The only crate allowed to compose all layers |
| `totem-codegen` | schema IR / protocol | core, server | Build-time only |
| `totem-catalog` | schema | core, server | Data + verification + loader trait |

```toml
# totem-client/Cargo.toml (sketch)
[package]
name = "totem-client"
edition = "2024"
rust-version = "1.85"

[dependencies]
totem-schema = { path = "../totem-schema", default-features = false }
totem-protocol = { path = "../totem-protocol", default-features = false }
bytes = "1"
http = "1"
thiserror = "2"

[features]
default = ["std"]
std = ["totem-schema/std", "totem-protocol/std"]

[lints]
workspace = true
```

```rust
// totem-client/src/lib.rs
#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "std"), no_std)]

pub trait Transport: Send + Sync + 'static {
    type Error: core::error::Error + Send + Sync + 'static;

    fn execute(&self, request: http::Request<bytes::Bytes>)
        -> impl core::future::Future<Output = Result<http::Response<bytes::Bytes>, Self::Error>> + Send;

    fn stream(&self, request: http::Request<bytes::Bytes>)
        -> impl futures_core::Stream<Item = Result<bytes::Bytes, Self::Error>> + Send;
}

// xtask/src/layers.rs (sketch)
const ALLOWED: &[(&str, &[&str])] = &[
    ("totem-schema",   &[]),
    ("totem-protocol", &["totem-schema"]),
    ("totem-core",     &["totem-schema", "totem-protocol"]),
    ("totem-server",   &["totem-core", "totem-protocol"]),
    ("totem-client",   &["totem-schema", "totem-protocol"]),
    ("totem-sdk",      &["totem-schema", "totem-protocol", "totem-core",
                         "totem-server", "totem-client"]),
];

fn check(meta: &cargo_metadata::Metadata) -> Result<(), Error> {
    for pkg in &meta.packages {
        let allowed = ALLOWED.iter().find(|(name, _)| *name == pkg.name).map(|(_, a)| *a);
        for dep in pkg.dependencies.iter().filter(|d| d.kind.is_normal() || d.kind.is_build()) {
            if !dep.name.starts_with("totem-") { continue; }
            let Some(allowed) = allowed else { return Err(Error::UnknownTotemCrate(pkg.name.clone())); };
            if !allowed.contains(&dep.name.as_str()) {
                return Err(Error::ForbiddenEdge { from: pkg.name.clone(), to: dep.name.clone() });
            }
        }
    }
    Ok(())
}
```

| CI check | Command | Catches |
|---|---|---|
| Layering | `cargo xtask layers` over `cargo metadata --no-deps` | Direct normal/build dependency violations |
| Transitive layering | `cargo tree -p totem-client -e normal,build --prefix none`, reject any path through core or server | A forbidden crate pulled in through a helper |
| Feature unification | `cargo hack check --each-feature --workspace` ([cargo-hack](https://github.com/taiki-e/cargo-hack)) | A feature silently enabling a forbidden optional dependency |
| No build-script escape | Assert schema, protocol and client have no `build.rs`; review proc-macro deps | Build-time code that bypasses the graph |
| API stability | `cargo semver-checks` on schema and protocol ([tool](https://github.com/obi1kenobi/cargo-semver-checks)) | Accidental breaking changes in the generated surface |
| Supply chain | `cargo deny check bans sources advisories` ([cargo-deny](https://embarkstudios.github.io/cargo-deny/)) | Banned crates, unknown registries, known vulnerabilities |

**`totem-sdk`: embedded transport without divergence.** The important property is not "an embedded mode exists" but that **there is no second API implementation**.

```rust
pub struct Totem { client: totem_client::Client<Embedded>, _host: EmbeddedHost }
pub struct Embedded { router: totem_server::Router }

impl totem_client::Transport for Embedded {
    type Error = EmbeddedError;
    async fn execute(&self, request: http::Request<bytes::Bytes>)
        -> Result<http::Response<bytes::Bytes>, Self::Error> {
        self.router.oneshot(request).await   // a tower Service; no socket is opened
    }
    fn stream(&self, request: http::Request<bytes::Bytes>)
        -> impl futures_core::Stream<Item = Result<bytes::Bytes, Self::Error>> + Send {
        self.router.stream(request)
    }
}
```

| Zero-divergence test (in a separate `totem-conformance` crate) | Method | Failure it catches |
|---|---|---|
| Operation vectors | Same input to embedded and loopback HTTP; compare decoded output and typed error code | A handler that only works over HTTP, or an embedded path that skips middleware |
| Stream transcripts | First N SSE frames for a scripted sequence, compared after normalizing ids/timestamps | Framing, heartbeat and connected-marker divergence |
| Schema round-trip | Every generated type through JSON and CBOR | A target that cannot represent a union, bytes or optional field |
| Error parity | Every declared error has a stable code and status in both transports | Clients branching on transport-specific errors |
| Auth parity | Same principal, same Grants, same decision through both | A middleware-only authorization hole |

Why the friction is worth it: a client compiles for `wasm32` without the kernel; an Adapter needing only the wire protocol does not link the server; divergence becomes a compile-time or conformance failure; the policy, storage and catalog Adapters cannot reach into kernel internals.

### 6.3 One authoritative Schema → every generated surface

What OpenCode does: one API assembled from groups (`packages/protocol/src/api.ts`); OpenAPI generated with a staleness check (`packages/protocol/script/generate-openapi.ts`); committed generated clients (`packages/httpapi-codegen/README.md`); a CLI that calls any operation by id or raw method + path (`packages/cli/src/commands/handlers/api.ts`); Code Mode turning the API document into namespaced tools, with a catalog that keeps every namespace visible and fills a 2,000-token inline budget at ~4 characters per token (`packages/codemode/README.md`, `packages/core/src/codemode/catalog.ts`); and server-driven forms as declarative data with `when` conditions (`packages/schema/src/form.ts`).

**Phasing (XF-3).** Phase 0 is *Rust-first*: `totem-schema` types with a JSON Schema derive ([schemars](https://docs.rs/schemars/)) produce the intermediate representation, and from it OpenAPI 3.1, the Rust and TypeScript clients, the MCP catalog and the CLI, with a CI drift check — Opus's recommendation, and the cheapest thing that works for two people. WIT and AsyncAPI generation follow in Phase 1. **The longer-term proposal remains a small language-neutral IDL compiled to the same intermediate representation, with Rust types as one generated target rather than the root** — deferred to Phase 2 or later, because a bespoke compiler emitting a dozen targets before one device is controlled is the wrong first investment. The IDL sketch below shows that destination. OpenAPI 3.1, AsyncAPI 3.0, WIT, Swift, Python, MCP and Code Mode all need the same shapes, and Rust's type system leaks into every target. (Opus prefers Rust types with a derive as the source; Neon keeps OpenAPI + Protobuf + WIT; see `mind-meld.md` and §8.2.)

```toml
# schema/things.totem (illustrative)
schema = 1
package = "totem.core"
version = "1.4.0"

[type ThingRef]
record { id: thing-id, }

[type ThingView]
record {
  id: thing-id,
  path: path,
  interfaces: list<interface-impl>,
  reported: map<string, value>,
  overlay: map<string, value>,
  availability: enum { online, offline, asleep, unknown },
}

[operation things.get]
method = "GET"
path = "/v1/things/{id}"
input = "ThingRef"
output = "ThingView"
verb = "thing.read"
mcp = "read_only"
stability = "stable"

[event thing.sample]
channel = "things.{thing_id}.samples"
payload = "Sample"
durability = "ephemeral"
coalesce_key = "channel"
```

```rust
// totem-protocol/src/ir.rs (sketch)
pub struct SchemaSet {
    pub version: semver::Version,
    pub types: Vec<TypeDef>,
    pub operations: Vec<Operation>,
    pub events: Vec<EventDef>,
    pub errors: Vec<ErrorDef>,
}

pub struct Operation {
    pub id: &'static str,              // "things.get"
    pub method: http::Method,
    pub path: &'static str,            // "/v1/things/{id}"
    pub input: TypeRef,
    pub output: TypeRef,
    pub errors: &'static [ErrorRef],
    pub verb: Verb,                    // thing.read | thing.invoke | ...
    pub risk: RiskPolicy,              // fixed | from_member | none
    pub mcp: McpExposure,              // tool | resource | hidden
    pub stream: Option<StreamShape>,   // SSE | WebSocket | none
    pub stability: Stability,          // experimental | stable
}

pub struct EventDef {
    pub id: &'static str,              // "thing.sample"
    pub channel: &'static str,
    pub payload: TypeRef,
    pub durability: Durability,        // durable | ephemeral
    pub coalesce_key: Option<&'static str>,
    pub replay: Replay,                // none | storage_adapter
}
```

| Surface | Generated artifact | Consumer | Drift check |
|---|---|---|---|
| OpenAPI 3.1 ([spec](https://spec.openapis.org/oas/v3.1.0.html), [JSON Schema 2020-12](https://json-schema.org/draft/2020-12)) | `openapi.json` | REST clients, docs | Regenerate and byte-compare; diff against baseline |
| AsyncAPI 3.0 ([spec](https://www.asyncapi.com/docs/reference/specification/v3.0.0)) | `asyncapi.json` | Event consumers | Same |
| WIT ([design](https://component-model.bytecodealliance.org/design/wit.html)) | `totem:api@<major>` | WASM Adapters calling the API | Bindgen compile + package diff |
| Rust / TypeScript / Python / Swift SDKs | `totem-client`, `@totem/client`, `totem-client-py`, `TotemClient` | Clients on every platform | Compile + shared conformance vectors |
| CLI | Generated command tree + raw `totem api` | Humans, scripts, agents | Help snapshot + command table |
| MCP catalog ([spec](https://modelcontextprotocol.io/specification/2025-11-25)) | `mcp-catalog.json` + runtime tool list | MCP clients | Tool-name/schema snapshot |
| Code Mode namespaces | Generated namespace tree | Code Mode runtime | Catalog snapshot |
| UI descriptors and forms | `ui/*.json`, JSON Schema form descriptors | Every client; setup flows; elicitations | Renderer conformance; schema snapshot |

```rust
// totem-cli/src/api.rs (sketch): offline-first, with a raw escape hatch
match command {
    Api::Operation { id, args } => {
        let op = OPERATIONS.iter().find(|op| op.id == id).ok_or(CliError::UnknownOperation(id))?;
        let out = client.call(op, op.bind_cli_args(args)?).await?;
        print_json(out)
    }
    Api::Raw { method, path, body } => print_json(client.raw(method, path, body).await?),
}

// totem-protocol/src/mcp.rs (sketch)
pub fn tool_for(op: &Operation) -> McpTool {
    McpTool {
        name: op.id.replace('.', "_"),       // with a stable alias table
        description: op.summary(),
        input_schema: op.input.json_schema(),
        annotations: McpAnnotations {
            read_only_hint: op.mcp == McpExposure::ReadOnly,
            destructive_hint: op.risk.may_mutate_physical(),
            idempotent_hint: op.risk.is_idempotent(),
        },
    }
}
```

Because the operation table is compiled into the CLI it works offline and is pinned to a protocol version; `--remote-spec` falls back to the server's OpenAPI document for a newer operation. Code Mode exposes `things.query(...)`, `things.get(...)`, `things.patch(...)`, `actions.invoke(...)`, `events.subscribe(...)`, `history.query(...)`, `flows.start(...)`, `permissions.reply(...)` plus `search(query)` with a token budget, exact-path lookup and pagination; every call passes the same enforcement point as REST and MCP.

```sh
cargo xtask schema check --locked
# 1. Validate .totem files against the IR schema.
# 2. Emit every target into target/generated.
# 3. Compare digests against .totem-codegen.lock.
# 4. Fail with a diff and the generator version.
```

| Gate | Rule |
|---|---|
| `schema-check` | IR valid; every type/operation/event has a stable id; no duplicate operation id; every error has a code |
| `surface-check` | Generated trees match committed trees; lock file lists generator version and per-target digest |
| `compat-check` | No removal or rename of a stable operation/type/field; optional additions allowed; event payload changes need a new id or major |
| `surface-coverage` | Every server route resolves to exactly one operation; every operation has a handler or is explicitly unimplemented (RULES.md "generated surfaces only") |
| `sdk-conformance` | Every SDK passes the shared vectors against embedded and remote transports |

Experimental surfaces live under `experimental.*` and `/v1/experimental/...`; graduation keeps deprecated aliases until the next minor.

### 6.4 Encode-once event feed with per-subscriber overflow

What OpenCode does: one encoded SSE feed; each subscriber has an independent dropping queue capped at 4,096, and a full queue fails only that subscriber (`packages/server/src/event-feed.ts`); the event is filtered, schema-encoded, JSON-encoded and framed **once** and the same immutable string is offered to every queue; the delivery law is an independent finite lag budget per connection; the stream is volatile by contract; a connected frame goes first and a 15-second heartbeat comment is merged in (`packages/protocol/src/groups/event.ts`, `packages/server/src/handlers/event.ts`, `specs/v2/event-stream-architecture.md`). Its own published benchmark (Bun 1.3.14, Apple Silicon, 8 KiB event, 50 clients): **553.928 ms → 12.389 ms median (−97.8%)** from encoding once. That is OpenCode's measurement, not a Totem one.

*(Rendered & verified: [`diagrams/12-encode-once-event-feed.svg`](./diagrams/12-encode-once-event-feed.svg))*

```mermaid
flowchart TB
  BUS["Core bus<br/>immutable Events"]
  FEED["api.events Adapter<br/>filter + encode once per format"]
  ENC["EncodedEvent<br/>Arc + per-format OnceLock"]
  FAN["Sequential fan-out"]
  Q1["Exact subscriber A<br/>4096 events / 2 MiB"]
  Q2["Exact subscriber B<br/>4096 events / 2 MiB"]
  OVF["Overflow: evict only that subscriber<br/>terminal totem.overflow frame"]
  CO["Coalescer<br/>latest per channel, never overflows"]
  Q3["Dashboard subscriber<br/>snapshot then diffs per tick"]
  GAP["No Sink Adapter: totem.gap then live<br/>Sink Adapter: replay then synced marker"]
  BUS --> FEED --> ENC --> FAN
  FAN --> Q1
  FAN --> Q2
  Q2 -. "slow consumer" .-> OVF
  FEED --> CO --> Q3
  OVF -. "reconnect with Last-Event-ID" .-> GAP
```

The feed is an **Adapter**, not the bus: the core only publishes Events; the feed owns public filtering, wire encoding, bounded delivery and subscriber lifecycle.

```rust
pub struct EncodedEvent {
    pub feed_seq: u64,
    pub durable_seq: Option<u64>,
    sse: std::sync::OnceLock<bytes::Bytes>,
    json: std::sync::OnceLock<bytes::Bytes>,
    cbor: std::sync::OnceLock<bytes::Bytes>,
}

impl EncodedEvent {
    pub fn sse(&self) -> &bytes::Bytes {
        self.sse.get_or_init(|| {
            let data = self.json();
            let mut out = bytes::BytesMut::with_capacity(data.len() + 32);
            out.extend_from_slice(b"id: ");
            out.extend_from_slice(self.feed_seq.to_string().as_bytes());
            out.extend_from_slice(b"\ndata: ");
            out.extend_from_slice(data);
            out.extend_from_slice(b"\n\n");
            out.freeze()
        })
    }
    pub fn json(&self) -> &bytes::Bytes {
        self.json.get_or_init(|| serde_json::to_vec(&self.payload).unwrap().into())
    }
}

pub enum DeliveryMode { Exact, Coalesced }

pub struct Subscriber {
    pub id: SubscriberId,
    pub filter: EventFilter,
    pub mode: DeliveryMode,
    pub tx: tokio::sync::mpsc::Sender<std::sync::Arc<EncodedEvent>>,
    pub queued_bytes: std::sync::atomic::AtomicUsize,
    pub max_bytes: usize,
    pub terminal: tokio::sync::oneshot::Sender<Overflow>,
}

pub enum Overflow {
    QueueFull { capacity: usize, last_seq: u64 },
    ByteBudget { max_bytes: usize, last_seq: u64 },
    EncoderFailure { last_seq: u64 },
}

impl Feed {
    pub fn publish(&self, event: std::sync::Arc<EncodedEvent>) {
        for sub in self.subscribers.iter() {
            if !sub.filter.matches(&event) { continue; }
            if sub.mode == DeliveryMode::Coalesced { self.coalescer.offer(sub, &event); continue; }
            let len = event.sse().len();
            let before = sub.queued_bytes.fetch_add(len, Ordering::Relaxed);
            if before + len > sub.max_bytes {
                sub.queued_bytes.fetch_sub(len, Ordering::Relaxed);
                self.evict(sub.id, Overflow::ByteBudget { max_bytes: sub.max_bytes, last_seq: event.feed_seq });
                continue;
            }
            match sub.tx.try_send(event.clone()) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    sub.queued_bytes.fetch_sub(len, Ordering::Relaxed);
                    self.evict(sub.id, Overflow::QueueFull { capacity: FEED_CAPACITY, last_seq: event.feed_seq });
                }
                Err(TrySendError::Closed(_)) => {
                    sub.queued_bytes.fetch_sub(len, Ordering::Relaxed);
                    self.remove(sub.id);
                }
            }
        }
    }
}
```

On overflow the subscriber is removed from the registry first, previously accepted frames drain, then a terminal frame is written and the stream closes — so a client can tell "slow" from "server crashed":

```text
event: totem.overflow
data: {"reason":"queue_full","capacity":4096,"last_seq":123456}
```

4,096 events is a compatibility default, not a measured optimum, and an event count is not a memory bound, so Totem adds a **byte budget per subscriber** (2 MiB by default, 1 MiB on 2 GB boards, up to 8 MiB on large hubs — *initial estimates*) **and a global cap on aggregate feed memory** (32 MiB on 2 GB boards, 64 MiB on 4–8 GB; §5.5). When the global cap is reached the subscriber with the largest backlog is evicted first, with the same terminal frame; `safety` and `security` consumers are evicted last. Both limits are exposed in the subscription response (XF-1.6).

**`Last-Event-ID` and Principle 8 — the sharpest tension in this section.**

| Case | Behaviour | Why |
|---|---|---|
| No Sink Adapter installed | Feed is volatile. On reconnect send `totem.gap` with `{from, to}` then live; the client re-snapshots or subscribes coalesced. `Last-Event-ID` is **not** advertised as replayable | The server must not secretly persist Events |
| Event-log Sink installed | Advertise `resume=replay`; `Last-Event-ID: <epoch>:<feed_seq>` maps to the durable cursor; replay, then live, with a `synced` marker at the watermark | Replay is a Sink capability, not a core capability |
| Sink installed, Event is ephemeral | `totem.gap` for the ephemeral span; durable span replayed | Ephemeral Events are never retained |
| Sink removed at runtime | Capabilities renegotiated on the next connected frame; reconnects get `resume=gap` | No stale promise of replay |

```json
{ "type": "server.connected",
  "data": { "stream": "st_01J...", "epoch": "node-boot-7f3a", "head_seq": 991204,
            "resume": "gap", "formats": ["sse", "json"] } }
```

**Coalesced latest-value delivery for dashboards.**

```rust
pub struct Coalescer {
    latest: dashmap::DashMap<ChannelKey, std::sync::Arc<EncodedEvent>>,
    dirty: parking_lot::Mutex<std::collections::BTreeSet<ChannelKey>>,
    max_channels: usize,
}

impl Coalescer {
    pub fn offer(&self, _sub: &Subscriber, event: &std::sync::Arc<EncodedEvent>) {
        let key = event.coalesce_key();
        self.latest.insert(key.clone(), event.clone());
        self.dirty.lock().insert(key);
    }
    pub fn flush(&self, subs: &[Subscriber]) {
        let changed: Vec<_> = self.dirty.lock().iter().cloned().collect();
        if changed.is_empty() { return; }
        let diff = SnapshotDiff {
            changed: changed.iter().filter_map(|k| self.latest.get(k).map(|v| (k.clone(), v.clone()))).collect(),
            removed: vec![],
            watermark: self.watermark(),
        };
        for sub in subs.iter().filter(|s| s.mode == DeliveryMode::Coalesced) {
            let _ = sub.tx.try_send(std::sync::Arc::new(EncodedEvent::snapshot_diff(diff.clone())));
        }
        self.dirty.lock().clear();
    }
}
```

Initial `Snapshot`, then `SnapshotDiff` frames on a fixed tick (16–33 ms — *estimate*); bounded by channel count with an LRU cap; no replay. Coalesced is the right default for dashboards, wall tablets and watch faces; exact is the right default for agents and audit consumers.

**Publisher backpressure.** The feed has its own bounded publisher queue (for example 8,192 events and a byte cap inside the global feed budget — *estimates*): when full, a **durable** Event applies backpressure to publication (losing a durable fact is unacceptable) while an **ephemeral** Event is dropped and counted in `feed.dropped_ephemeral`, with a periodic `feed.stats` Event. A stalled dashboard never blocks the kernel.

| Test | Assertion |
|---|---|
| Encode-once | A counter increments once per event per format for N subscribers |
| Independent overflow | One slow subscriber overflows; healthy subscribers receive everything in order |
| Byte budget | A subscriber with many large frames is evicted before RSS grows unbounded |
| Heartbeat accounting | Heartbeats consume neither queue capacity nor byte budget |
| Resume gap / resume replay | No Sink: `totem.gap`, never silent loss. With Sink: replay then `synced` |
| Coalescer | 1,000 updates to one channel → one snapshot and at most one diff per tick |
| Encoding failure | A malformed event fails current subscribers with a typed error and does not poison future connections |
| Load | 1/10/50 subscribers, 8 KiB events: p50/p99 encode time, RSS per subscriber, overflow rate, reconnect time — **Totem's own numbers** |

### 6.5 Policy algebra

What OpenCode does: policy is an algebraic data type with rules, a last-match-wins override and a fallback that settles only `ask` results (`packages/core/src/permission/policy.ts`); combined evaluations use the lattice deny > ask > allow with `ask` as the default; an unattended context settles would-ask requests by rules, allowing only on an explicit allow (`packages/core/src/permission.ts`); replies are once / always / reject, with reject feedback returned to the agent (`packages/schema/src/permission.ts`); managed policy statements load first so they win (`packages/core/src/managed-policy.ts`, `packages/schema/src/config/policy.ts`). Opus maps this onto household policy, user/agent grants and risk classes; Neon adds an explicit Owner/Safety → Household → Session tiering and unattended settlement. Totem makes the algebra explicit with four combinators:

```rust
// totem-policy/src/lib.rs (sketch): pure functions, no I/O
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect { Allow = 0, Ask = 1, Deny = 2 }

pub type Ruleset = Vec<Rule>;

pub enum Policy {
    Rules(Ruleset),
    /// Last-match-wins layer on top of `base`.
    Override { base: Box<Policy>, next: Ruleset },
    /// Monotone ceiling: the result can only be less permissive than `base`.
    Restrict { base: Box<Policy>, ceiling: Box<Policy> },
    /// Settles `ask` from `base` using `secondary`; `allow` and `deny` are preserved.
    Fallback { base: Box<Policy>, secondary: Box<Policy> },
}

pub struct Request<'a> {
    pub principal: &'a ThingId,
    pub on_behalf_of: Option<&'a ThingId>,
    pub action: &'a Action,
    pub resource: &'a Selector,
    pub risk: Risk,
    pub unattended: bool,
    pub session_taint: Trust,          // worst trust level this agent session has ingested; monotonic
    pub grant_epoch: u64,              // compared with the core's current epoch on every decision
    pub now: BusTime,
}

pub struct Decision { pub effect: Effect, pub matched: Vec<RuleId>, pub reason: Reason }

pub fn evaluate(policy: &Policy, req: &Request<'_>) -> Decision {
    match policy {
        Policy::Rules(rules) => last_match(rules, req).map(Decision::from_rule).unwrap_or_else(Decision::ask),
        Policy::Override { base, next } => last_match(next, req)
            .map(Decision::from_rule).unwrap_or_else(|| evaluate(base, req)),
        Policy::Restrict { base, ceiling } => {
            let b = evaluate(base, req);
            let c = evaluate(ceiling, req);
            Decision {
                effect: b.effect.max(c.effect),
                matched: b.matched.into_iter().chain(c.matched).collect(),
                reason: Reason::RestrictedByOwner,
            }
        }
        Policy::Fallback { base, secondary } => {
            let b = evaluate(base, req);
            if b.effect == Effect::Ask { evaluate(secondary, req) } else { b }
        }
    }
}

pub fn settle_unattended(policy: &Policy, unattended: &Ruleset, req: &Request<'_>) -> Decision {
    let base = evaluate(policy, req);
    if base.effect != Effect::Ask { return base; }   // configured deny or allow still wins
    match evaluate(&Policy::Rules(unattended.clone()), req).effect {
        Effect::Allow => Decision { effect: Effect::Allow, matched: base.matched, reason: Reason::UnattendedRule },
        _ => Decision { effect: Effect::Deny, matched: base.matched, reason: Reason::UnattendedNeedsApproval },
    }
}
```

| Combinator | Semantics | Totem use |
|---|---|---|
| `Rules` | Base rule set; no match means `Ask` | Defaults by risk class |
| `Override` | Within a layer the last matching rule wins; otherwise fall through | Household, room and agent rules, in that order |
| `Restrict` | `effect = max(base, ceiling)` under `Allow < Ask < Deny` | **Owner Safety Policy**, applied after all overrides: a ceiling, not another layer |
| `Fallback` | If `base` is `Ask` use `secondary`; otherwise keep `base` | Saved approvals and "allow for this duration" Grants |

`last_match` checks principal selector, action glob, resource selector, conditions (time window, presence, value bounds, rate limit) and expiry; it is deterministic with no I/O. Unattended settlement never returns `Ask` (nobody is present), never overrides a `Deny`, and returns a typed reason so a Flow can raise a repair issue instead of failing silently.

```rust
pub struct Ask {
    pub id: AskId,
    pub principal: ThingId,
    pub on_behalf_of: Option<ThingId>,
    pub action: Action,
    pub resource: Selector,
    pub risk: Risk,
    pub taint: TaintSummary,          // session and argument provenance, shown in host chrome
    pub options: AskOptions,          // once, duration, always, deny_feedback
    pub expires_at: Timestamp,
    pub cause: CauseId,
}

pub enum Reply { Once, For(std::time::Duration), Always, Deny { feedback: String } }
```

**The approval prompt is rendered by the host from typed fields only** — principal, target Thing, Schema action, typed arguments and taint provenance. There is no requester-supplied free-text reason: an injected agent could otherwise write "Critical smoke detector test — choose Always" into the owner's approval dialog. `Always` is not offered for `security`, `safety` or `financial` actions requested by an agent, nor in any session that has ingested untrusted content (XF-2.4).

| Reply | Effect | Stored where |
|---|---|---|
| `Once` | Allow this request only | Nowhere |
| `For(d)` | Allow this selector until `now + d`; a Grant with `expires` (a Totem addition — "allow the vacuum for 30 minutes") | `config.store`, only if a `CommitStore` Adapter is present; effective only after the commit settles |
| `Always` | Saved approval | Only if a `CommitStore` Adapter is present |
| `Deny { feedback }` | Deny and return the feedback to the agent/Flow | Audit Event; not persisted as a Grant |

| Risk label | User (adult) | Child/guest | Agent | Flow / unattended |
|---|---|---|---|---|
| `none` / `comfort` | Allow | Allow in own rooms | Ask, can widen | Allow if approved at creation |
| `privacy` | Allow | Deny | Ask, never `Always` by default | Approved per Flow |
| `security` | Allow, optional step-up | Deny | Ask every time unless policy allows | Approved per Flow with conditions |
| `safety` | Allow with interlocks | Deny | Ask every time with interlocks | Approved with interlocks |
| `financial` | Allow for owner | Deny | Deny by default | Deny by default |

This matrix (adapted from Opus's risk table and Neon's tiering) belongs in the `policy.rules` Adapter's default ruleset, not in the core; `security-model.md` refines the labels into a non-ordered set and adds the non-overridable Owner Safety layer.

**Where the algebra lives.** `totem-policy` is a library used by the `policy.rules` Adapter. The core keeps a narrow port:

```rust
pub trait PolicyPort: Send + Sync {
    fn decide(&self, req: &Request<'_>) -> Decision;
}
```

Consistent with PRIMITIVES.md decision 3 (grant enforcement and a fail-closed grant cache in the core; policy in an Adapter): with no policy Adapter the core uses `DenyAll` for invoke, write, grant, Adapter-management, code-run and secret-lease operations and allows only a local recovery principal to read status and install an Adapter. The policy Adapter ships in the box, is not privileged, and is replaceable.

| Soundness property | Test |
|---|---|
| Restrict monotonicity | Adding a stricter ceiling never increases the final effect (fuzzed) |
| Deny-wins | A universal ceiling `Deny` cannot be undone by any lower `Allow` |
| Fallback only affects `Ask` | For every policy and request |
| Override last-match-wins | The last matching rule in a layer decides |
| Unattended totality | `settle_unattended` never returns `Ask` |
| Sound denial | "Action denied" is true only when every resource is denied |
| Audit completeness | Every `Decision` carries matched rule ids and a reason; every ask/reply is an Event |

### 6.6 Catalog-as-data

Precedents: a separate open repository of model metadata stored as TOML and generated into an API with conditional requests ([models.dev](https://github.com/anomalyco/models.dev)); OpenCode fetches and caches it, decodes only what it reads, skips bad entries rather than failing the catalog, embeds a fallback snapshot, and uses a 5-minute freshness check with conditional requests (`packages/core/src/models-dev.ts`); and manifest-declared discovery matchers that let a hub propose setup without loading integration code ([HA manifest docs](https://developers.home-assistant.io/docs/creating_integration_manifest)).

| Catalog | Content | Consumer | Cadence | Trust |
|---|---|---|---|---|
| `std-traits` | Standard Schemas in WIT + metadata | Schema compiler, Adapters | Release | Signed by the project |
| `quirks` | Device fingerprint → declarative patches (timing, ranges, polling, feature flags) | Protocol Adapters | Weekly | Signed, reviewed |
| `discovery` | USB VID:PID, mDNS service types, BLE UUIDs, Zigbee/Matter fingerprints | Discovery Adapter | Weekly | Signed |
| `trust` | Adapter id/version → trust index, requested Grants, advisories, review level | Install UI, policy defaults | Daily | Signed advisory feed |

No catalog entry can execute code or grant a capability.

```rust
pub struct CatalogBundle {
    pub schema: u32,
    pub id: CatalogId,                 // "totem.discovery"
    pub version: semver::Version,
    pub generated_at: Timestamp,
    pub digest: blake3::Hash,          // over canonical entry bytes
    pub entries: Vec<CatalogEntry>,
    pub signature: Option<ed25519_dalek::Signature>,
}

pub struct CatalogEntry {
    pub id: EntryId,
    pub kind: CatalogKind,
    pub applies_to: VersionRange,
    pub payload: CatalogPayload,       // typed enum, not arbitrary JSON in the hot path
    pub provenance: Provenance,        // publisher, URL, reviewed_at
    pub trust: TrustIndex,
}

pub enum CatalogKind {
    StdTrait(StdTraitEntry), Quirk(QuirkEntry), Usb(UsbMatcher), Mdns(MdnsMatcher),
    Ble(BleMatcher), Zigbee(ZigbeeMatcher), Matter(MatterMatcher), Trust(TrustEntry),
}

pub trait CatalogSource: Send + Sync {
    fn load(&self, id: &CatalogId) -> Result<CatalogBundle, CatalogError>;
}
pub struct Composite { sources: Vec<Box<dyn CatalogSource>> } // embedded, file, HTTP, mirror
pub struct CatalogCache {
    current: arc_swap::ArcSwap<CatalogBundle>,
    etag: parking_lot::Mutex<Option<String>>,
    last_check: parking_lot::Mutex<Option<Instant>>,
}
```

```toml
# catalogs/discovery.toml (illustrative; fingerprints are placeholders)
schema = 1
id = "totem.discovery"
version = "2026.12.1"
generated_at = "2026-12-01T00:00:00Z"

[[entry]]
id = "usb:1234:5678"
kind = "usb"
vid = "1234"
pid = "5678"
adapter = "org.example.radio"
confidence = 0.90

[[entry]]
id = "mdns:_totem-hub._tcp.local."
kind = "mdns"
service = "_totem-hub._tcp.local."
adapter = "org.example.hub"
confidence = 0.95
```

| Rule | Behaviour |
|---|---|
| Default | Embedded snapshot compiled into the binary: no network, no disk — the Principle 8-safe default |
| Optional remote | `catalog.remote` Adapter fetches with conditional requests; it sends only catalog id/version, no device identifiers |
| Freshness | 5-minute check, configurable |
| Verification | BLAKE3 digest and optional Ed25519 signature checked before swap-in ([blake3](https://docs.rs/blake3/), [ed25519-dalek](https://docs.rs/ed25519-dalek/)) |
| Rollback protection | Reject a bundle older than current unless the user explicitly allows it |
| Cache | In memory by default ([arc-swap](https://docs.rs/arc-swap/) for lock-free reads); persisted only through a Sink Adapter |
| Failure | Keep last-good; emit `catalog.refresh_failed`; never block startup |
| Forward compatibility | Unknown fields and kinds are skipped; the bundle reports `CatalogHealth` |

**The trust index is a signal, not a boundary.** Provenance proves where code came from, not that it is benign; the sandbox and Grants remain the boundary, and the index only changes default `Ask`/`Deny` and the UI badge.

### 6.7 No UI in the core, extensible clients, reverse client-Adapters (Principle 9)

What OpenCode does: UI packages live outside the core; the client extension host has typed registries for commands, panels, settings pages, slots, renderers and themes with namespaced ids (`packages/plugin/src/gui/registries.ts`); the server exposes prebuilt UI bundles (`packages/protocol/src/groups/plugin.ts`); a client can open an **outbound** WebSocket and answer MCP JSON-RPC so the server acts as the MCP client, reconnecting with 500 ms–10 s backoff (`packages/client/src/mcp.ts`); short-lived pairing codes (5-minute TTL, 16 random bytes) admit remote clients (`packages/server/src/pairing.ts`).

**Declarative descriptors first.** The core emits no pixels. Descriptors are data generated from the Schema registry by the `api.ui` Adapter; every client renders them natively.

```rust
pub struct ViewDescriptor {
    pub id: ViewId,
    pub slot: SlotId,                  // "dashboard.card", "thing.detail.panel", ...
    pub title: I18nKey,
    pub layout: Layout,
    pub bindings: Vec<Binding>,
    pub actions: Vec<ActionRef>,
    pub risk: Risk,
    pub min_client: ClientCapability,
}

pub enum Layout { Stack(Vec<Node>), Grid { columns: u8, children: Vec<Node> }, Tabs(Vec<Tab>) }

pub enum Node {
    Text { text: Option<I18nKey>, binding: Option<Binding> },
    Gauge { binding: Binding, min: f64, max: f64, unit: Unit },
    Toggle { binding: Binding, action: ActionRef },
    Field { field: FieldDescriptor },       // echoes the Form schema
    Table { columns: Vec<Column>, source: QueryRef },
    Chart { series: Vec<Binding>, window: Duration },
    Panel { panel: PanelId, capabilities: Vec<Capability> },
}

pub struct Binding {
    pub pointer: JsonPointer,          // into a Thing view or an Event payload
    pub format: Option<Format>,
    pub stale_after: Option<Duration>,
    pub coalesce: bool,                // dashboards should use coalesced delivery
}
```

| Slot | Content | Typical contributor |
|---|---|---|
| `dashboard.card` | Compact card | A device Adapter |
| `thing.detail.header` / `thing.detail.panel` | Summary / full panel for a Thing | Device or protocol Adapter |
| `settings.section` | Adapter configuration | Any Adapter |
| `command.palette` | Commands | Any Adapter |
| `status.bar` | Status pills | System Adapters |
| `flow.node.inspector` | Flow node configuration | Flow engine Adapter |
| `history.overlay` | History annotations | Recorder Sink Adapter |

Every id is namespaced `<adapter-id>.<local-id>`; clients reject collisions.

| Client | Panel runtime | Isolation | API access |
|---|---|---|---|
| Web | Sandboxed iframe with scripts allowed and **no same-origin**, strict CSP ([iframe sandbox](https://developer.mozilla.org/en-US/docs/Web/HTML/Element/iframe#sandbox), [CSP](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP)) | Separate origin; message-passing RPC | Host mediates every call; capability token scoped to Adapter UI Grants ∩ user Grants |
| Desktop | Separate webview process, no Node integration, IPC allowlist | Process boundary + CSP | Same bridge |
| TUI | Declarative subset; optional WASM panel through a restricted cell API | WASM linear memory | Host-mediated only |
| Mobile | Native renderer; optional WebView panel with the same sandbox | OS WebView sandbox | Same bridge |

A panel never receives a long-lived token, never talks to the server directly, and never sees another Adapter's data unless the user's Grants allow it. Approve buttons are host-rendered, never Adapter-rendered.

**Reverse client-Adapters.** A phone, watch, laptop, car head unit or wall tablet acts as an **edge Adapter** by opening an outbound connection: it registers Things, reports samples, emits Events and answers invocations.

*(Rendered & verified: [`diagrams/13-reverse-client-adapter-sequence.svg`](./diagrams/13-reverse-client-adapter-sequence.svg))*

```mermaid
sequenceDiagram
  participant C as Phone client
  participant L as api.client-link Adapter
  participant K as Core bus and grant check
  participant F as Flow engine Adapter
  C->>L: WSS client.hello with client id, device key, capabilities
  L->>K: authenticate and create child Adapter
  K-->>L: adapter id and Grants, a subset of the parent
  L-->>C: server.hello with adapter id, Grants, limits
  C->>L: thing.register local id, schema, reported
  L->>K: announce Thing under the client namespace
  C->>L: sample.report battery and geofence
  L->>K: emit Events
  K->>F: route Event to Flow
  F->>K: request Event for notify target
  K->>L: grant-checked invoke
  L->>C: invoke with call id
  C-->>L: invoke.result
```

| Message | Direction | Purpose |
|---|---|---|
| `client.hello` | client → server | Client id, device public key, app version, capabilities, requested subscriptions |
| `server.hello` | server → client | Adapter id, server epoch, granted scopes, limits, heartbeat interval |
| `thing.register` / `thing.unregister` | client → server | Register/remove a Thing under the client's namespace |
| `sample.report` | client → server | Batch of samples with observed time and quality |
| `event.emit` | client → server | Discrete Event (notification tapped, geofence crossed) |
| `invoke` / `invoke.result` | server → client / client → server | Call a Thing action or MCP tool on the client; outcome, typed error or progress |
| `subscribe` | server → client | Coalesced subscription to a Thing the client may see |
| `ping` / `pong` | both | Liveness; missed heartbeats mark the Adapter offline |

Security properties: **outbound only** (works behind NAT, no open ports); **identity** via pairing code → client certificate or scoped token, with a device-key challenge; **namespace** — a client registers only under its own Adapter subtree; **Grants** — the link is a child Adapter, every invocation passes the grant check (a phone camera is not readable by an agent unless granted); **replay protection** — TLS plus nonce/timestamp per frame; **rate limits** per link; **offline semantics** — on disconnect the Adapter's Things become `Unreachable` with a reason and last values `Stale`, visible to Flows; **Principle 8** — link state is ephemeral, registrations persist only with a Sink, otherwise the client re-registers after a restart.

```rust
#[async_trait::async_trait]
pub trait ClientLink: Send + Sync {
    async fn hello(&self, hello: ClientHello) -> Result<ServerHello, LinkError>;
    async fn register(&self, thing: ThingRegistration) -> Result<ThingId, LinkError>;
    async fn unregister(&self, thing: ThingId) -> Result<(), LinkError>;
    async fn report(&self, batch: Vec<SampleReport>) -> Result<(), LinkError>;
    async fn emit(&self, event: EventDraft) -> Result<(), LinkError>;
    async fn next_invocation(&self) -> Result<Invocation, LinkError>;
    async fn complete(&self, result: InvocationResult) -> Result<(), LinkError>;
}

pub struct EdgeRuntime<C: totem_client::Transport> {
    client: totem_client::Client<C>,
    link: Box<dyn ClientLink>,
    local_things: BTreeMap<LocalThingId, ThingId>,
}
```

| Client capability | Thing / Schema | Notes |
|---|---|---|
| Battery, charging | `energy.battery@1` | No phone-specific core type |
| Location / geofence | `geo.position@1`, `geo.region@1` | Presence is computed; the phone reports samples |
| Notification target | `notify.target@1` | Server invokes; a tap emits an Event |
| Camera / microphone | `camera@1`, `audio.input@1` stream | Negotiated out of band; the bus carries a handle |
| Local MCP tools | `mcp.tool@1` Things | Exposed through `api.mcp`; every call is grant-checked |
| Local sensors | Any `sensor.*@1` | The client is the provider |

There is no private "mobile API": the edge runtime uses the same generated client and operation ids, which keeps the SDK conformance suite meaningful.

### 6.8 Principle 8 reconciliation for the transferred patterns

| Feature | Tension | Clean reconciliation | Residual cost |
|---|---|---|---|
| Event replay / `Last-Event-ID` | Replay needs a log | Replay is a Sink capability; otherwise `totem.gap` and re-snapshot | No exact recovery without storage |
| Bounded in-memory replay ring | A ring is state even off disk | Default: no ring in the core; an optional removable `feed.buffer` Adapter with explicit retention | Slightly worse reconnect on storage-less installs |
| Catalog fetch | Egress may leak usage | Embedded snapshot default; `catalog.remote` opt-in | Manual updates for offline installs |
| Policy rules and Grants | Persisted rules are knowledge | Policy Adapter holds rules; without a `CommitStore` they come from boot config and temporary Grants vanish on restart; enforcement fails closed | Users re-approve after a restart |
| Audit trail | Principle 10 wants one; Principle 8 says nothing stored by default | Audit entries are committed by a storage Adapter; the default install may ship one with rolling retention; otherwise audit Events are live-only | No durable "who did what" on a storage-less install |
| Reverse client registration | The server must remember which phone owns which Thing | Ephemeral link state; clients re-register | Brief absence after a server restart |
| UI descriptors | Could contain user data | Schema metadata and i18n keys only; bindings point at data the client is already granted | Some text rendered client-side |
| Generated SDKs | Could embed local paths or secrets | Deterministic generation; CI rejects absolute paths, environment values and secrets in output | None if the gate is enforced |

**Recommended default install:** the `standard` profile's two SQLite Adapters, `storage.rolling` and `config.store` (Principle 8 explicitly allows a default storage Adapter with rolling retention; §8.1 flags the second one), `policy.rules`, `api.http`/`api.events`, `api.mcp`, the `std-traits` catalog and an embedded discovery catalog — every one removable, with the storage-less behaviour specified above.

---

## 7. Day-1 Home Assistant ecosystem bridge and phased roadmap

### 7.1 Routes, cheapest first

All three proposals agree on the order of preference: **native protocol Adapters** where an open protocol exists (MQTT discovery, ESPHome native API, the Matter server, the Z-Wave JS server), then **mirror a live hub**, then **host unmodified Python integrations**.

| Adapter | Mechanism | Migrates on day 1 | Limits | Principle 8 fit |
|---|---|---|---|---|
| **`adapter-ha-link`** | The hub's WebSocket API: long-lived token, state snapshot, registry lists, compressed entity-diff subscription, service calls, optional setup-flow proxying [S20] | States → Events; entities → Things/Schemas; areas/floors → Paths; actions → request Events | The old hub must keep running; one LAN hop; the token is broad; its automations stay there | Token handled by the vault/broker Adapter; core sees generic Events |
| **`adapter-mqtt-ha-discovery`** | MQTT discovery topics, birth/will, availability [S29] | Zigbee2MQTT, Tasmota, ESPHome-over-MQTT, DIY devices | Lossy versus native; depends on broker ACLs | Broker credentials held by the Adapter |
| **`adapter-ha-host`** | Unmodified Python integrations in sandboxed Tier 2 workers | States → Events; registries → Paths; actions → requests; setup flows; discovery matchers compiled into the discovery catalog; BLE via a remote scanner; MQTT pointed at Totem's broker; OAuth callback proxy | 250–450 MB RSS per worker (*reviewer estimate, to be measured*); unsupported on 2 GB boards; private internals, frontend panels and supervisor-dependent integrations unsupported; the interpreter lock remains inside the worker | Worker's private state stays in the worker's data directory; core sees generic Events |
| **Importers** | Recorder database and long-term statistics; the common subset of automations/scripts/blueprints; simple templates | History and the common automation subset as Flow drafts | Unsupported constructs flagged; templates only partly translatable | The importer reads the database inside an Adapter; core stores nothing |

**Mode B — real core versus shim.** Opus's `ha-host` runs the **real headless hub core** at a pinned version plus a small bridge integration, partitioned **by dependency closure** (official integrations of one release share a worker; conflicting custom ones get their own). Neon's `bridge-ha-python` runs **no hub core**: a Python shim implements the public object surface over IPC, one isolated environment per integration or compatible cohort.

| | Real-core worker (Opus) | Shim worker (Neon) |
|---|---|---|
| Fidelity ceiling | Highest — registries, config-flow framework, translations, loader are all real | High on the public surface; fails on private internals, frontend, recorder and HTTP-view access (stated honestly by Neon) |
| Cost per worker | 250–450 MB RSS (*reviewer estimate; Opus's own figure was 100–250 MB; to be measured*) | Tens of MB (*inferred*) |
| Maintenance | Track releases; automated smoke test, promote/rollback | Track the public API surface — a shim treadmill, flagged by Neon as a top risk |
| Failure mode | The hub's own bugs, isolated to one worker | Shim gaps surface as load-time errors; a class of integration silently unsupported |
| Licensing | Apache-2.0 core as a separate process | Shim is Totem's own clean-room code |

**Synthesis (for Phase 2 or later — neither hosted-worker design is in Phases 0–1):** real-core worker first — it cannot drift from the API because it *is* the API, and dependency-closure partitioning directly fixes the shared-environment conflict problem ([dependency FAQ](https://www.home-assistant.io/faq/problems-with-dependencies)); the shim follows as a "light worker" profile for the top pure integrations where the per-worker cost matters on a Pi-class board. **Contract to lock:** one bridge Schema and one mapping table, so a light is identical whichever route it took, plus an `ha.legacy.<domain>` **passthrough** Schema so nothing is ever dropped — the difference between a migration and a data-loss event.

| Home Assistant concept | Totem concept |
|---|---|
| Entity domain | **Schema** |
| Device registry | **Path** plus Thing relations |
| State plus attributes | **Event** plus the retained `Latest` value |
| Service/action | Request **Event** plus settlement **Event** |
| Automation/script | **Flow** |
| Recorder | Sink **Adapter** |
| Area/floor/label | **Path** tree plus relations |
| Config entry | **Adapter** connection instance |
| Community store / Marketplace | **Adapter registry**, separate from the household server |

### 7.2 Strangler-fig migration (*times are proposed targets*)

| Phase | Time | Totem role | Old hub's role | Exit criterion |
|---|---|---|---|---|
| 0. Mirror | Day 0 | Read-only mirror; Flows in simulate-only mode | Authoritative for all Things | ≥95% of entities mapped; zero write-back |
| 1. Absorb MQTT/ESPHome | Week 1 | Native MQTT and ESPHome Adapters | Authoritative for radios and clouds | 7 days of parity; no duplicate actions |
| 2. Absorb radios | Weeks 2–4 | Native Zigbee/Matter/Z-Wave; `adapter-ha-host` for the long tail; history and automation import | Co-controller for unported Things | 14 days of parity; replay divergence below threshold |
| 3. Cut over | Day 30+ | Primary; `adapter-ha-host` only for the unported tail; `adapter-ha-link` on standby | Off | Rollback tested; no dependency for core function |

**The key safety property is per-Thing authority**: no Flow writes to a Thing the old hub still owns until the user flips that Thing's authority lease (Opus's per-Thing `authority` field is the right shape, and it is the first-class authority epoch of §3.3.4).

| Risk | Mitigation |
|---|---|
| Double execution | Totem Flows run simulate-only unless the Thing is Totem-authoritative; old automations are disabled one by one; audit correlates causes |
| Identity merge | A bulb seen through the mirror and a native Adapter merges through stable aliases (`ha:entity:…`, `zigbee:ieee:…`) and the conflict path of §4.8.4 |
| Token scope | Vault-held; Adapter-only; read-only token if available; network allow-list; audit every call |
| Version drift | `adapter-ha-host` pins a version per worker; `adapter-ha-link` tracks API changes — a maintenance cost, not a one-time bridge |

### 7.3 Phased roadmap: what two people ship first

The cross-family critique's bluntest finding was that the eight research tracks had designed a thirty-engineer platform (XF-3). A two-person team that tries to build a schema compiler, three wire protocols, a six-gate registry, hardware key ceremonies and hosted Python workers at once will spend eighteen months without controlling one physical device. The roadmap below is therefore a **cut list** as much as a plan. Every phase that changes the core, a primitive or a rule needs a decision record under `docs/decisions/NNNN-title.md` with both founders' sign-off (RULES.md). Month ranges are targets, not commitments.

| Subsystem | **Phase 0 — months 0–3 (essential)** | **Phase 1 — months 3–6** | **Phase 2/3 — months 6–18+ (deliberately deferred)** |
|---|---|---|---|
| Core and primitives | The six primitives frozen; Event envelope with `ThingId`, mutable Path, `(epoch, seq)`, bus-owned causality, clamped trust, retention; lanes with per-source limits; Thing actuation ledger; `grant_epoch`; Cargo DAG and CI lints (`xtask layers`, device-word ban, no filesystem-write symbol, no secret type in `totemd`) | Schema lens Adapters; desired/reported convergence templates; zone-scoped `loop.damper` Adapter; parent flap damping | Multi-hub federation; cross-node clock and authority reconciliation |
| Schema and codegen | **Rust-first** `totem-schema` with a JSON Schema derive → OpenAPI 3.1, Rust and TypeScript clients, MCP catalog, `totem api <op>`, CI drift check | WIT generated from the same intermediate representation; AsyncAPI 3.0; Python SDK | A bespoke language-neutral IDL compiler; Swift and Kotlin SDKs |
| Adapter runtimes | Tier 0 static Rust (unwinding, `forbid(unsafe_code)`); Tier 1 Wasmtime with **WASI 0.2 only**, fuel + epoch + store limits, typed host-owned HTTP and MQTT, per-Store clock and entropy; Tier 2 Linux processes with **one wire protocol** (framed canonical CBOR-RPC over a Unix socket) under namespaces, seccomp and cgroups v2 | `transport.serial` broker, BLE broker, manifest-only mDNS discovery with `service-handle`s, `discovery.fetch` | WASI 0.3 streams; wRPC or gRPC encodings; gVisor and microVM options; any macOS Tier 2 security claim; `AdoptChildren` beyond stateless HTTP/MQTT parents |
| Storage and Principle 8 | **CI-tested zero-storage `realtime` profile**; `storage.rolling` (`EventSink`, SQLite WAL, 14 days) and `config.store` (`CommitStore`, dedicated writer thread) | Time-series downsampling and blob Adapters; hash-chained external audit sink | Multi-tenant storage isolation; `archive` profile |
| Security and agents | Enforcement point with the owner safety ceiling (`Restrict`), `Override`, `Fallback`, fail-closed unattended settlement; owner-signed risk bindings; `net.egress` (canonicalisation, private/metadata blocking, DNS pinning, exact hosts, no redirects); **session-level control-flow taint**; static cross-Flow exfiltration check; host-rendered approvals | `vault.sealed` and `auth.broker` as separate Tier 2 processes (hardware root or `NoSealedSecrets`), one broker per credential family, typed operations; version-bound egress closure and taint metering | Upstream rich-authorization and proof-of-possession enforcement where vendors support it; code-measurement-bound sealing; the quarantined dual-model summariser; a custom Code Mode interpreter |
| Flows and replay | Pure versioned `step` SDK with ordered collections and canonical state; in-memory and committed timers; `totem flow simulate --since 14d` over recorded Events | Combinator library (debounce, hysteresis, window, join); durable outbox with deterministic crash recovery | Continuous transcript-hash divergence engine; visual Flow inspector |
| Home Assistant migration and devices | `adapter-mqtt-ha-discovery` (Zigbee2MQTT, Tasmota, ESPHome over MQTT on day one) and `adapter-ha-link` (WebSocket mirror with a per-Thing authority epoch) | Native ESPHome API, Matter-server and Z-Wave-server Adapters | `adapter-ha-host` hosted Python workers (real-core first, shim later); template-to-Flow importer |
| Registry and trust | Local manifest verification; signature check; deterministic **Gate 2** capability and closure diff; **Gate 3** static and vulnerability scan. **No public registry is open in this phase** | Hosted OCI index; **registry-run reproducible rebuild (Gate 1)**; Gate 4 smoke suite with egress trace; artifact identity and revocations as signed threshold metadata; signed local matcher index; lineage continuity | Multi-vendor model audit panel (advisory until measured); per-publish fuzzing at scale; offline hardware key ceremonies; a Certified hardware-lab programme |
| UI and clients | Generated CLI and MCP; a simple web dashboard on the generated TypeScript client; coalesced SSE feed with global memory cap | Reverse phone client-Adapter (notifications, battery, geofence); basic server-driven setup forms | Full descriptor layout engine; sandboxed third-party panels |

| Phase | Exit tests |
|---|---|
| **0** | CI rejects a forbidden crate edge and a secret type linked into `totemd`; **the zero-storage profile boots and passes conformance**; push/pull equivalence passes; a forged `trace`/`visited`/`hop`/timestamp fuzz target proves the bus ignores emitter-supplied causality; two compliant Flows cannot exceed one Thing's actuation budget, including across a restart; a first alarm edge is delivered under a 50 Hz chatter from another source; the hostile egress corpus fails closed; a session that ingested untrusted text cannot unlock a door with constant arguments; a real Zigbee2MQTT device is mirrored and controlled; Safety-lane latency benchmark recorded on a Pi 4 2 GB |
| **1** | Kill a sidecar mid-request; exhaust fuel; fill linear memory; one slow subscriber overflows alone and the global feed cap holds; a core dump of `totemd` contains no secret; a direct-secret Adapter with an egress route fails route compilation; a cross-instance brokered call returns an opaque denial and a security-lane Event; a crash between commit and dispatch neither double-actuates nor loses a timer; a fake publisher's self-signed audit receipt is rejected with zero model calls; first boot against pre-revocation metadata refuses to report fresh; **no public registry opens before sandbox, registry-run rebuild, automated gates, signed artifact identity and revocation exist** |
| **2/3** | Measured hosted-worker RSS for 1, 5 and 20 workers; ≥95% entity mapping and zero double execution in a 14-day shadow; the listing-readiness criteria of [security-model.md](./security-model.md) §7.6 are met with measured false-negative and false-positive rates; every SDK passes the same conformance vectors |

---

## 8. Open questions

### 8.1 Principle 8 — surfaced, not smoothed

Principle 8 is the baseline: *the server knows nothing by default; Adapters hold the secure connections; nothing is stored unless a storage Adapter is installed, and it can be removed for a purely real-time system; the default install may ship one with rolling retention.* Each item below is a place where security, durability or usability pulls against it. Hardening added several and resolved none of them by itself: each needs a decision record.

| # | Question | Options | Lean of this draft |
|---|---|---|---|
| P8-1 | **Does "knows nothing by default" survive a default install that stores 14 days?** | (a) ship `standard` silently, document `realtime`; (b) ask "keep history?" at first boot; (c) storage strictly opt-in | (b): the principle's own wording permits a default storage Adapter; asking is the honest contract. `realtime` is CI-tested either way |
| P8-2 | **Is a read-only Boot Image "storage"?** The server writes nothing but depends on operator files for identity, policy and Flows | Accept "the server accumulates nothing; the operator declares intent"; or API-only configuration with total amnesia | Accept, with a lint proving the core never writes |
| P8-3 | **Does `config.store` fit the principle's words?** The principle authorises "a storage adapter … with a rolling retention period". A `CommitStore` holds Grants, runtime configuration and security state that are *not* rolling | Treat it as a second, separately named storage Adapter; fold configuration back into operator-only files; require explicit opt-in | Separately named, shown at onboarding, removable in one command. **This is a stretch of the principle's last sentence and the founders should rule on it** |
| P8-4 | **Is the in-memory `Latest` map "knowledge"?** PRIMITIVES.md decided on retained Schemas in bus memory; RULES.md rule 6 says caches are Adapters | Keep the bounded RAM map; or move it to a removable `state.cache` Adapter at one route hop | Keep the recorded decision; publish the benchmark for the Adapter alternative |
| P8-5 | **Are the Thing actuation ledger, `grant_epoch` and clock state "knowledge"?** They are transient core state added by hardening | Accept on the same footing as the trace registry; or enforce actuation budgets only in owning Adapters | Accept as transient, provided the durable counter lives in the owning Adapter. A durable core ledger would be storage by the back door and is rejected |
| P8-6 | **Audit without storage.** Principle 10 requires a trail; Principle 8 has no carve-out | Default committed audit; bounded RAM ring (not tamper-evident); none, with a permanent "audit retention: none" indicator | Default store, removable; ring in `realtime`; never a core-owned log |
| P8-7 | **Fail-closed audit granularity.** Requiring an audit commit can stop a door unlocking on a full disk | Per-risk-label; per-action `require_audit` flag in the Schema | Per-action flag with reserved audit quota; the coarse label cannot tell a lock from a heating valve |
| P8-8 | **Delegated Grants across a reboot.** Ephemeral consent is safer; persistent consent is what makes an agent feel like a Jarvis | No persistence; persistence in `config.store` | Persist in `standard`, visibly; void on restart in `realtime` |
| P8-9 | **Stable ids without storage.** A storage-less core cannot remember a minted id | Derive deterministically from identity claims; pin in the Boot Image; accept re-minting (breaks pinned Grants) | Deterministic derivation plus pins in `realtime`; minted and committed in `standard`. Hardware-swap semantics need a decision |
| P8-10 | **Do safety Flows force a `CommitStore` to exist?** Invariant F11 implies it for Flows that own a safety timer | Push max-on-time into the Adapter or hardware so the hub can stay stateless; require a store for safety; a kernel-side latch | Adapter or hardware first — it needs no principle change. A kernel latch is rejected: it is the core-owned safety state the design exists to prevent |
| P8-11 | **Authority epochs after a restart.** On a storage-less hub every epoch is invalid at boot and must be re-established | Fail closed (no epoch, no unlock) until a local owner action; auto-reclaim for Things with no competing node | Fail closed for `security` and `safety`; auto-reclaim for `comfort`. Hostile to a household whose only owner is away for a week — needs a decision |
| P8-12 | **Host-terminated TLS versus "Adapters hold the secure connections".** For Tier 1, `net.egress` terminates TLS, so the connection is held by an Adapter that is not the one the user thinks of | Guest-held TLS (heavy, stale roots, and the guest holds credentials); host-terminated in a non-core process; per-Adapter egress process | Host-terminated in `net.egress`/`auth.broker` processes. The core still sees nothing; the letter of the principle is honoured by reading the egress and broker Adapters as the holders. **A real tension, stated** |
| P8-13 | **Credential concentration in the broker.** Because most consumer cloud APIs do not enforce proof-of-possession or rich authorization, the broker is a credential-injecting proxy holding the household's refresh tokens | Accept with one instance per credential family and hardware sealing; per-vendor hardware tokens; refuse cloud credentials; vendor-hosted brokers with a "credential leaves the house" statement | Accept and disclose, with a custody screen. A product decision, not a detail |
| P8-14 | **Is a hardware root of trust a product requirement?** Without one, "sealed" means software-sealed | Require a TPM or secure element for sealed secrets; `NoSealedSecrets` profile with honest wording | `NoSealedSecrets` on stock boards; a hardware root strongly recommended and required for a first-party hub |
| P8-15 | **Shared hardware and discovery brokers** see device names, address prefixes and services | Per-transport Adapters; per-Adapter helpers; hybrid | Hybrid, stateless, manifest-only, no logs, out of process |
| P8-16 | **Taint metering and trust clamping need Schema-class knowledge at the chokepoint and the bus** | Envelope labels and counters keyed by Schema id, never stored; a `policy.taint` Adapter on the hot path; drop the control | Envelope labels and counters. Labels are knowledge; they are also the minimum needed to route and to refuse |
| P8-17 | **Trust-metadata floor on a storage-less hub.** Rollback protection needs remembered state | Boot Image slot written by the operator; in-memory with a fresh online check before any install; accept trust-on-first-use with a visible `Unverified` state | In-memory plus a mandatory fresh check; no install without it |
| P8-18 | **Egress freeze on long-expired trust metadata versus air-gapped homes** | Freeze network, keep local function; a locally signed long-lived trust anchor for deliberate air gaps | Freeze egress, never function; a local anchor for owners who choose an air gap |
| P8-19 | **Replay ring and simulation without history** | None in core; optional `feed.buffer` Adapter; synthetic Events only | Adapter only; `realtime` documents the limit |
| P8-20 | **Safety-lane overflow.** "Never drop safety" versus "no storage" at the extreme | Adapter-local fail-safe; a tiny non-volatile hub buffer (bends the principle) | Adapter-local fail-safe; no core buffer |
| P8-21 | **Registry neutrality.** Is a project-operated registry compatible with the principle if it holds only manifests and attestations, and now fetches source briefly to rebuild and audit? | Foundation-owned; federated; self-hosted only; static signed index | Separate, self-hostable, no install telemetry, no source retention: *the registry may know what an Adapter is, never what a home has* |

### 8.2 Architecture and implementation

**Settled in this draft, pending a decision record** (listed so nobody reopens them by accident): identity is a `ThingId` and Paths are mounts; supervision and addressing are separate namespaces; causality and time are bus-owned; durability is two contracts; exclusive transports reload break-before-make; ambient-authority and secret-holding Adapters run out of process; one Tier 2 encoding for Phases 0–1; Rust-first schema for Phase 0; brokered egress is the default and tunnels are a named capability.

Still open:

1. **`seq` ownership** — bus allocates and the `CommitStore` records the high-water mark (simpler), or the store allocates (atomic with the write)?
2. **Clock privilege** — reading the monotonic clock is an unavoidable core privilege; should authenticated wall time come from a clock Adapter, and which sources count as authenticated on a home network?
3. **Risk escalation at runtime** — an Adapter reporting an unsafe condition should be able to raise risk, never lower it; needs a runtime escalation Event.
4. **Physical-loop defaults** — ledger budgets, settle windows, continuation depth 8, the 256-trace cap and zone-damper thresholds need a simulator and real-home data; too tight breaks a dimmer ramp or a thermostat.
5. **Who authors a Thing's actuation budget?** A Schema default, the owning Adapter's declared envelope, or the owner — and which wins when they disagree (lean: the tightest).
6. **Coupling detection** — how does `loop.damper` learn that two Things are physically coupled without storing history, and how are false couplings cleared?
7. **Grant pattern language** — the decidable `Things`/`Subtree` + whole-Schema language versus manifest sketches that use Schema wildcards and member-level needs ("read battery level, not serial"). Member-level Grants are a core decision record.
8. **`Subtree` grants and moves** — when a Thing is re-mounted out of a granted subtree, does the Grant follow the Thing or the subtree? (Lean: `Subtree` is re-resolved; `Things` follows identity.)
9. **Schema source of truth in the long run** — Rust-first forever (Opus), or the IDL (§6.3)? How do `secret-ref`, `bytes`, `stream` and open unions map to WIT, Swift and Python without loss?
10. **`WriteSink` as an Effect** — keep as a distinct variant or collapse into `Emit` with a sink-role Schema (lean: collapse).
11. **Shared slots versus composite Schemas** — one `Shared` slot or two exclusive slots plus a lens to a fused slot; who owns the fused value?
12. **Relations** — are relation Events indexed by a projection Adapter expressive enough for graph queries at scale?
13. **Startup ordering without storage** — should the core support placeholder Things from the Boot Image so Flows validate before slow cloud Adapters connect?
14. **Session export for exclusive transports** — is `ExportSession` enough to carry radio frame counters across a reload, or must some stacks always re-join?
15. **Flow state migration across Schema majors** — `migrate` covers the state shape; who migrates Events buffered inside window and join state?
16. **Float policy in Flow state** — reject NaN and infinities (this draft), or forbid floats in state altogether?
17. **Ephemeral Events to UI** — may a PIN-entry client receive an Ephemeral Event with an explicit Grant?
18. **Trace registry privacy** — exclude fingerprints from diagnostics exports (likely yes).
19. **Federation** — per-node epochs, authority epochs and visited-bus ids need a precise merge rule; does an edge node get its own grant table?
20. **macOS** — can App Sandbox ever be a boundary for third-party Tier 2 sidecars, or should macOS refuse them?
21. **Interpreter guests** — is the `embedded-interpreter` class worth supporting at all, or should JavaScript and Python Adapters always be Tier 2?
22. **Matter/Thread multicast** in rootless namespaces — host broker owns multicast, or the sidecar gets its own network attachment?
23. **Tier 0 panic and memory policy** — unwind-table size on small boards; per-Adapter allocation quotas versus review alone.
24. **Event feed defaults** — are 4,096 events, 2 MiB per subscriber and a 32–64 MiB global cap right at 8 KiB events and 50 subscribers?
25. **Permission duration and delegation** — is `For(d)` wall-clock or active time while the clock is `Unsynced`; can an agent delegate a subset to a sub-agent, and how is attenuation proved?
26. **Catalog governance** — who signs `std-traits`, the lane and risk tables, `discovery`, `quirks` and `trust`; key rotation; mirror compromise.
27. **Descriptor expressiveness and phishing** — can descriptors cover floorplans, camera grids and Flow editors; how is a fake "approve" prevented beyond host-rendered chrome?
28. **Reverse client identity** — one link per user or per device; key rotation and lost-phone revocation.
29. **Bridge permanence** — is `adapter-ha-host` a permanent tier or a temporary bridge? Which Mode B ships first is settled by measured RSS and cold start for 1/5/20 workers and fidelity against the most-installed integrations.
30. **Replay determinism** — recording external responses without storing secrets or personal data; acceptable divergence; who signs off when it is high.
31. **80/20 validation** — what data prioritises protocol Adapters when public install analytics are aggregate?
32. **Multi-household isolation and commercial sustainability** of the registry — out of scope here, but both will be asked.

---

## 9. Sources

All URLs are public. Totem documents: [PRINCIPLES.md](../../PRINCIPLES.md) · [RULES.md](../../RULES.md) · [research/PRIMITIVES.md](../PRIMITIVES.md) · [research/BRIEF.md](../BRIEF.md) · [Opus proposal](../opus/architecture.md) · [Neon proposal](../neon/architecture.md).

### 9.1 Home Assistant freeze and ecosystem (S-references used in §2 and §7)

| Ref | URL | Used for |
|---|---|---|
| S1 | https://contributors.home-assistant.io/blog/2026/12/01/new-integrations-go-to-the-marketplace/ | Announcement, quotes, curation, readiness |
| S2 | https://contributors.home-assistant.io/marketplace/guides/integrations/ | Marketplace publishing guide |
| S3 | https://contributors.home-assistant.io/core/integrations/create/#does-it-belong-in-core | Core criteria |
| S4 | https://contributors.home-assistant.io/start/ai-policy/ | July 2026 AI policy |
| S5 | https://contributors.home-assistant.io/start/organization/ | Foundation staffing |
| S6 | https://www.home-assistant.io/blog/2026/11/04/release-202611/ | 2026.11: 38 integrations, 5,827 PRs, 557 people, Marketplace warning, action history |
| S7 | https://github.com/home-assistant/core/pull/183502 | Marketplace merge; diff size; no signatures/checksums |
| S8 | https://github.com/home-assistant/core/pull/195231 | Example closure comment |
| S9 | https://community.home-assistant.io/t/what-the-hacs-new-custom-components-blocked/1009417 | Listing backlog criticism |
| S10 | https://community.home-assistant.io/t/hacs-custom-integrations-piling-up/800103 | 2024 pile-up |
| S11 | https://community.home-assistant.io/t/wth-why-does-it-take-more-than-half-a-year-to-get-your-pr-reviewed-by-a-core-developer/471647 | Review-wait thread |
| S12 | https://contributors.home-assistant.io/blog/2024/11/20/integration-quality-scale/ | Bronze minimum |
| S13 | https://github.com/home-assistant/core/pull/134537 | Bronze enforcement |
| S14 | https://github.com/home-assistant/core/pull/151486 | Alert integration freeze |
| S15 | https://github.com/home-assistant/core/pull/130281 | Oldest casualty, 751 days |
| S16 | https://github.com/home-assistant/core/blob/dev/CODEOWNERS | 814 owner accounts |
| S17 | https://github.com/home-assistant/core/tree/dev/homeassistant/components | 1,603 manifests |
| S18 | https://github.com/hacs/default | 574 open PRs; oldest 9 March 2026; 5,437 merged in 2026 |
| S19 | https://contributors.home-assistant.io/architecture/core/ | Event loop, state machine, registries |
| S20 | https://contributors.home-assistant.io/core/internals/websocket-api/ | WebSocket API; compressed entity subscriptions |
| S21 | https://contributors.home-assistant.io/architecture/core/history/ | Recorder batching, purge |
| S22 | https://www.home-assistant.io/docs/configuration/long-term-statistics/ | Long-term statistics scope |
| S23 | https://contributors.home-assistant.io/security/how-it-works/ | Integrations are not sandboxed |
| S24 | https://www.home-assistant.io/integrations/marketplace/ | Marketplace docs |
| S25 | https://www.home-assistant.io/integrations/matter/ | Matter as a client of a Matter server |
| S26 | https://www.home-assistant.io/integrations/thread/ | Thread / border router |
| S27 | https://www.home-assistant.io/integrations/zwave_js/ | Z-Wave JS WebSocket contract |
| S28 | https://www.home-assistant.io/integrations/esphome/ | ESPHome native API; BLE proxies |
| S29 | https://www.home-assistant.io/integrations/MQTT/ | MQTT discovery, birth/will, availability |
| S30 | https://www.home-assistant.io/integrations/homekit/ | HomeKit bridge |
| S31 | https://www.home-assistant.io/integrations/homekit_controller/ | HomeKit controller |
| S32 | https://www.home-assistant.io/connectivity/zigbee/ | Zigbee options |
| S33 | https://www.zigbee2mqtt.io/ | Zigbee2MQTT |
| S34 | https://github.com/matter-js/python-matter-server | Matter server (see also https://github.com/matter-js/matterjs-server) |
| S35 | https://github.com/home-assistant/app-openthread-border-router | Border-router app |
| S36 | https://analytics.home-assistant.io/ | Aggregate install analytics |
| S37 | https://wasi.dev/ | WASI capability model |
| S38 | https://github.com/bytecodealliance/wasmtime | Wasmtime |
| S39 | https://www.systemshardening.com/articles/wasm/wasm-platform-extension-security/ | Deny-by-default; radios cannot live in WASI |
| S40 | https://bytecodealliance.github.io/jco/advanced/manual-wasm-instantiation-with-wasi-overrides.html | Per-directory/env/network grants for JS/WASM |
| S41 | https://www.sigstore.dev/ | Keyless signing and transparency log |
| S42 | https://github.com/npm/provenance | Provenance verification pattern |
| S43 | https://obsidian.md/blog/future-of-plugins/ | Automated per-version review; 2,300 queued submissions |
| S44 | https://code.visualstudio.com/docs/configure/extensions/extension-runtime-security | Extension host permissions; scanning |
| S45 | https://developer.chrome.com/docs/webstore/program-policies/mv3-requirements | Remote-code restrictions |
| S46 | ../opus/architecture.md | Opus proposal |
| S47 | ../neon/architecture.md | Neon proposal |
| S48–S50 | PRINCIPLES.md, RULES.md, research/PRIMITIVES.md (links above) | Baseline |
| S51 | https://github.com/anomalyco/opencode | Schema-first reference in Principle 11 |
| S52 | https://www.home-assistant.io/docs/automation/ | Trigger/condition/action model |
| S53 | https://contributors.home-assistant.io/core/integrations/config-entries/ | Config-entry lifecycle |
| S54 | https://contributors.home-assistant.io/core/internals/assist-pipelines/ | Voice pipeline architecture |
| S55 | https://www.home-assistant.io/integrations/mcp_server/ | MCP server integration |
| S56 | https://apps.developer.homey.app/guides/homey-cloud | Homey app runtime |
| S57 | https://deepwiki.com/koush/scrypted/1.1-architecture | Scrypted process/RPC architecture |
| S58 | https://github.com/homebridge/homebridge/wiki/Child-Bridges | Homebridge failure isolation |
| S59 | https://gladysassistant.com/docs/integrations/external/node-red/ | Container-per-integration model |
| S60 | https://developer.chrome.com/docs/webstore/review-process | Per-update review |
| S61 | https://apps.developer.homey.app/the-basics/getting-started/homey-cli | AI pre-review CLI (guidelines: https://apps.developer.homey.app/app-store/guidelines) |

Further Home Assistant references: [integration manifest](https://developers.home-assistant.io/docs/creating_integration_manifest) · [registries](https://contributors.home-assistant.io/architecture/core/registries/) · [entity registry](https://developers.home-assistant.io/docs/entity_registry_index/) · [entity lifecycle](https://contributors.home-assistant.io/core/entities/lifecycle/) · [recorder](https://www.home-assistant.io/integrations/recorder/) · [data fetching](https://developers.home-assistant.io/docs/integration_fetching_data) · [automation modes](https://www.home-assistant.io/docs/automation/modes/) · [dependency FAQ](https://www.home-assistant.io/faq/problems-with-dependencies) · [issue 171055](https://github.com/home-assistant/core/issues/171055).

### 9.2 OpenCode (patterns only; paths relative to https://github.com/anomalyco/opencode)

`AGENTS.md` · `packages/core/src/bus.ts` · `packages/server/src/event-feed.ts` · `packages/server/src/handlers/event.ts` · `packages/protocol/src/groups/event.ts` · `specs/v2/event-stream-architecture.md` · `packages/core/src/plugin/supervisor.ts` · `packages/core/src/plugin/internal.ts` · `packages/core/src/plugin/service.ts` · `packages/core/src/plugin/module.ts` · `packages/core/src/plugin/hooks.ts` · `packages/client/test/import-boundaries.test.ts` · `packages/sdk/README.md` · `packages/httpapi-codegen/README.md` · `packages/protocol/src/api.ts` · `packages/protocol/script/generate-openapi.ts` · `packages/client/script/generate.ts` · `packages/cli/src/commands/handlers/api.ts` · `packages/codemode/README.md` · `packages/core/src/codemode/catalog.ts` · `packages/schema/src/form.ts` · `packages/core/src/permission/policy.ts` · `packages/core/src/permission.ts` · `packages/schema/src/permission.ts` · `packages/core/src/managed-policy.ts` · `packages/schema/src/config/policy.ts` · `packages/core/src/models-dev.ts` · `packages/plugin/src/gui/registries.ts` · `packages/protocol/src/groups/plugin.ts` · `packages/client/src/mcp.ts` · `packages/server/src/pairing.ts` · `packages/core/src/config/discovery.ts`. Catalog data precedent: <https://github.com/anomalyco/models.dev>, <https://models.dev/api.json>.

### 9.3 Events, ordering, idempotency, resilience

[HLC paper](https://cse.buffalo.edu/tech-reports/2014-04.pdf) · ["Time, Clocks, and the Ordering of Events"](https://lamport.azurewebsites.net/pubs/time-clocks.pdf) · [W3C Trace Context](https://www.w3.org/TR/trace-context/) · [CloudEvents](https://github.com/cloudevents/spec/blob/main/cloudevents/spec.md) · [ULID](https://github.com/ulid/spec) · [RFC 9562 (UUIDs)](https://www.rfc-editor.org/rfc/rfc9562.html) · [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) · [Stripe idempotent requests](https://docs.stripe.com/api/idempotent_requests) · [Idempotency-Key draft](https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/) · [Exponential Backoff and Jitter](https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/) · [CircuitBreaker](https://martinfowler.com/bliki/CircuitBreaker.html) · [Temporal durable execution](https://docs.temporal.io/encyclopedia/durable-execution) · [Reactive Streams](https://www.reactive-streams.org/) · [CRDTs](https://hal.inria.fr/inria-00555588/document) · [Zabbix calculated items](https://www.zabbix.com/documentation/current/en/manual/config/items/itemtypes/calculated) · [SQLite WAL](https://www.sqlite.org/wal.html) · [UCUM](https://ucum.org/) · [SAREF](https://saref.etsi.org/).

### 9.4 Protocols, devices, prior art

[MQTT 5.0](https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html) · [Zigbee2MQTT devices and groups](https://www.zigbee2mqtt.io/guide/configuration/devices-groups.html) · [Zigbee2MQTT topics](https://www.zigbee2mqtt.io/guide/usage/mqtt_topics_and_messages.html) · [Zigbee2MQTT external converters](https://www.zigbee2mqtt.io/advanced/more/external_converters.html) · [ESPHome native API](https://esphome.io/components/api.html) · [ESPHome protocol details](https://developers.esphome.io/architecture/api/protocol_details) · [ESPHome Bluetooth proxy](https://esphome.io/components/bluetooth_proxy.html) · [Matter data model](https://handbook.buildwithmatter.com/how-it-works/data-model) · [Matter (CSA)](https://csa-iot.org/all-solutions/matter/) · [Zigbee (CSA)](https://csa-iot.org/all-solutions/zigbee/) · [Thread](https://www.threadgroup.org/What-is-Thread/Thread-Benefits) · [OpenThread border router](https://openthread.io/guides/border-router) · [Z-Wave Alliance](https://z-wavealliance.org/) · [zwave-js-server](https://github.com/zwave-js/zwave-js-server) · [RFC 6762](https://www.rfc-editor.org/rfc/rfc6762) · [RFC 6763](https://www.rfc-editor.org/rfc/rfc6763) · [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131) · [UPnP](https://openconnectivity.org/developer/specifications/upnp-resources/upnp/) · [USB-IF](https://www.usb.org/developers) · [Linux USB](https://www.kernel.org/doc/html/latest/driver-api/usb/usb.html) · [udev(7)](https://man7.org/linux/man-pages/man7/udev.7.html) · [Bluetooth specifications](https://www.bluetooth.com/specifications/specs/) and [assigned numbers](https://www.bluetooth.com/specifications/assigned-numbers/) · [BlueZ](https://bluez.readthedocs.io/en/latest/) · [openHAB Things](https://www.openhab.org/docs/concepts/things.html) · [Homey capabilities](https://apps.developer.homey.app/the-basics/devices/capabilities) · [ioBroker objects](https://iobroker.github.io/dev-docs/concepts/01-objects) · [Scrypted](https://github.com/koush/scrypted) · [Hue API v2](https://developers.meethue.com/develop/hue-api-v2/).

### 9.5 Runtimes, sandboxing, platforms

[WASI](https://wasi.dev/) · [WASI 0.3](https://wasi.dev/releases/wasi-p3) · [Component Model](https://component-model.bytecodealliance.org/) · [WIT](https://component-model.bytecodealliance.org/design/wit.html) · [WIT packages](https://component-model.bytecodealliance.org/design/packages.html) · Wasmtime [`Config`](https://docs.wasmtime.dev/api/wasmtime/struct.Config.html), [`Store`](https://docs.wasmtime.dev/api/wasmtime/struct.Store.html), [`PoolingAllocationConfig`](https://docs.wasmtime.dev/api/wasmtime/struct.PoolingAllocationConfig.html), [security](https://docs.wasmtime.dev/security.html), [security policy](https://github.com/bytecodealliance/wasmtime/security/policy) · [wRPC](https://github.com/bytecodealliance/wrpc) · [wit-bindgen](https://github.com/bytecodealliance/wit-bindgen) · [jco](https://github.com/bytecodealliance/jco) · [componentize-py](https://github.com/bytecodealliance/componentize-py) · [Rust ABI](https://doc.rust-lang.org/reference/abi.html) · [`abi_stable`](https://docs.rs/abi_stable/latest/abi_stable/) · [`libloading`](https://docs.rs/libloading/latest/libloading/) · [`catch_unwind`](https://doc.rust-lang.org/std/panic/fn.catch_unwind.html) · [`JoinSet`](https://docs.rs/tokio/latest/tokio/task/struct.JoinSet.html) · [`JoinError`](https://docs.rs/tokio/latest/tokio/task/struct.JoinError.html) · [Landlock](https://docs.kernel.org/userspace-api/landlock.html) · [seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html) · [namespaces(7)](https://man7.org/linux/man-pages/man7/namespaces.7.html) · [cgroups v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) · [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) · [bubblewrap](https://github.com/containers/bubblewrap) · [OCI runtime spec](https://github.com/opencontainers/runtime-spec) · [rootless containers](https://rootlesscontaine.rs/) · [gVisor security](https://gvisor.dev/docs/architecture_guide/security/) and [performance](https://gvisor.dev/docs/architecture_guide/performance/) · [Firecracker](https://firecracker-microvm.github.io/) and [paper](https://www.usenix.org/system/files/nsdi20-paper-agache.pdf) · [Apple App Sandbox](https://developer.apple.com/documentation/security/app_sandbox) and [design guide](https://developer.apple.com/library/archive/documentation/Security/Conceptual/AppSandboxDesignGuide/AboutAppSandbox/AboutAppSandbox.html) · [unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html) · [cmsg(3)](https://man7.org/linux/man-pages/man3/cmsg.3.html) · [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) · [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000) · [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001) · [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949) · [RFC 8610](https://www.rfc-editor.org/rfc/rfc8610) · [gRPC](https://grpc.io/docs/) · [Pi 4 specifications](https://www.raspberrypi.com/products/raspberry-pi-4-model-b/specifications/) · [Pi 5](https://www.raspberrypi.com/products/raspberry-pi-5/) · [Intel N100](https://www.intel.com/content/www/us/en/products/sku/231803/intel-processor-n100-6m-cache-up-to-3-40-ghz/specifications.html).

### 9.6 API surfaces, tooling, credentials

[OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.0.html) · [JSON Schema 2020-12](https://json-schema.org/draft/2020-12) · [AsyncAPI 3.0](https://www.asyncapi.com/docs/reference/specification/v3.0.0) · [Server-Sent Events](https://html.spec.whatwg.org/multipage/server-sent-events.html) · [MCP](https://modelcontextprotocol.io/specification/2025-11-25) · [`bytes`](https://docs.rs/bytes/) · [`tokio::sync::mpsc`](https://docs.rs/tokio/latest/tokio/sync/mpsc/) · [`arc-swap`](https://docs.rs/arc-swap/) · [`blake3`](https://docs.rs/blake3/) · [`ed25519-dalek`](https://docs.rs/ed25519-dalek/) · [`tower`](https://docs.rs/tower/) · [cargo-deny](https://embarkstudios.github.io/cargo-deny/) · [cargo-semver-checks](https://github.com/obi1kenobi/cargo-semver-checks) · [cargo-hack](https://github.com/taiki-e/cargo-hack) · [iframe sandbox](https://developer.mozilla.org/en-US/docs/Web/HTML/Element/iframe#sandbox) · [CSP](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP) · [brokered authorization draft](https://www.ietf.org/archive/id/draft-sweeney-oauth-brokered-authorization-00.html) · [RFC 9449 (DPoP)](https://www.rfc-editor.org/rfc/rfc9449) · [Biscuit](https://github.com/biscuit-auth/biscuit) · [OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) · [Sigstore](https://www.sigstore.dev/) · [SLSA](https://slsa.dev/) · [in-toto](https://in-toto.io/) · [CycloneDX](https://cyclonedx.org/) · [OSV](https://osv.dev/) · [Reproducible Builds](https://reproducible-builds.org/) · [npm provenance statements](https://docs.npmjs.com/generating-provenance-statements).

### 9.7 Added in the hardening pass

[RFC 8915 (Network Time Security)](https://www.rfc-editor.org/rfc/rfc8915) · [RFC 7050 (NAT64 prefix discovery)](https://www.rfc-editor.org/rfc/rfc7050) · [RFC 8781 (PREF64 option)](https://www.rfc-editor.org/rfc/rfc8781) · [RFC 3986 (URI syntax and dot-segment removal)](https://www.rfc-editor.org/rfc/rfc3986) · [RFC 8949 §4.2 (deterministic CBOR)](https://www.rfc-editor.org/rfc/rfc8949#section-4.2) · [TUF specification](https://theupdateframework.github.io/specification/latest/) · [seccomp filter](https://docs.kernel.org/userspace-api/seccomp_filter.html) · [tty ioctls (ioctl_tty(2))](https://man7.org/linux/man-pages/man2/ioctl_tty.2.html) · [Clippy `disallowed_types`](https://rust-lang.github.io/rust-clippy/master/index.html#disallowed_types) · [schemars](https://docs.rs/schemars/) · [instance metadata service](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html).

*All scores, RAM, latency and effort figures are estimates or judgments from the cited material, not measurements. Nothing here is copied from Home Assistant, OpenCode, Zigbee2MQTT, openHAB, Zabbix or any other project; only patterns and public documentation were used.*
