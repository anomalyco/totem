# Totem → Home Assistant Parity: Master Roadmap (Swarm Synthesis)

**Status:** research proposal, 2026-12-01. Fan-in of four disjoint research tracks (parity scorecard, Marketplace mechanics, clean-room HAP-IP reference, `wasm32` + hosting ladder), then audited by one senior review pass against [PRINCIPLES.md](../../PRINCIPLES.md), [RULES.md](../../RULES.md) and the six primitives in [research/PRIMITIVES.md](../PRIMITIVES.md) (Event, Path, Schema, Adapter, Route, Grant). Nothing here is decided until the founders sign a decision record.

**Date:** 2026-12-01.

**Method and honesty notes.**

- **Clean room (Principle 12).** Every Rust, WIT, TOML, JSON, YAML and unit-file sketch here is an original design and has not been compiled. Home Assistant, HACS, Apple's ADK, HAP-NodeJS and others are described in our own words and cited by public URL; protocol constants, byte IDs and formulas are restated facts, not copied code. One line of third-party C that a worker report quoted was removed in review (RV-15).
- **Labels.** *estimate* = arithmetic or engineering judgement; *inferred* = a conclusion drawn from cited facts; *unverified* = could not be confirmed against a public source in this pass. Unlabelled Home Assistant, HAP and platform facts carry a source reference `[Sn]` (§8).
- **What the review re-verified live on 2026-12-01:** the analytics counts behind every percentage in §2 [S1]; PR #183502 dates, author, merger and diff size (GitHub API) [S9]; the "58.1 %", "can't keep up", "Not completely" and "no signatures or checksums" quotes [S4][S5][S9]; the four catalog file sizes and entry counts [S76]; every crate version and licence in §4.9 [S105]; the HAP status-code set, the 100-attempt limit, the HKDF and nonce strings and the fixed-width SRP proof inputs in Apple's ADK [S90][S94]; HAP service type IDs for Fan and Speaker [S93]; Workers limits [S132]; WASI 0.3 status and the `wasm32-wasip3` tier [S118][S120]. Everything else is as verified by the originating worker and is labelled where it was not.
- **Review findings are folded in, not appended.** Where the review changed a worker's claim the text carries a tag `RV-n`; the full list is §6.1.
- **Home Assistant figures are an opt-in sample.** Analytics "do not reflect the entire userbase" [S3]. On 2026-12-01: **749,225** active installations, **593,244** sharing integration data [S1]. Percentages divide by 593,244 unless stated. A configured integration is a *reach ceiling*, never device share (*inferred*).
- **Vocabulary (RULES.md rule 10).** Adapter, Flow, Thing, Event, Path, Schema, Route, Grant for Totem. "Integration", "entity", "device", "accessory", "add-on" appear only when naming an external system's own concept.
- **Paths.** Totem Path examples use `/house/...`; OS paths use `/var/lib/totem`, `/srv/totem`, `/etc/totem`.
- **Companions.** System design: [architecture.md](./architecture.md). Security invariants SI-1..SI-31 and the six registry gates: [security-model.md](./security-model.md). Proposal comparison: [mind-meld.md](./mind-meld.md).

## Contents

1. Executive summary and 80/20 strategic thesis
2. Home Assistant 10-pillar parity scorecard and 80/20 hill-climb roadmap
3. Home Assistant Marketplace (Sep–Dec 2026) vs Totem Signed Adapter Registry
4. Clean-room Apple HAP-IP R2 wire reference and dual HomeKit Adapters
5. `totem-core` on `wasm32` and the 5-rung virtualization-first hosting ladder
6. Cross-cutting engineering risks, principle tensions and open decisions
7. Consolidated actionable execution checklist (next 90 days / Phase 0–2)
8. Sources

---

## 1. Executive summary and 80/20 strategic thesis

1. **The parity race is won by not running it.** Three Adapters — `adapter-ha-link` (mirror), `adapter-mqtt-ha-discovery` and `adapter-esphome` — reach roughly 60–70 % of what a reporting household can control for about 15 % of the protocol build surface (*estimate* from MQTT 48.1 %, ESPHome 27.6 % and the mirror covering every cloud brand [S1]). Everything else is sequenced behind them (§2.3).
2. **Two pillars score 10/10 on leverage: the core and the bridge.** The core because every later pillar inherits its mistakes; the bridge because one WebSocket client buys the 1,400-integration catalogue without one copied line (§2.1).
3. **Home Assistant's own freeze is the opening.** On 2026-12-01 Core closed to new integrations and supply moved to a Marketplace that is HACS merged into Core in one PR (opened 28 Sep, merged 1 Oct, shipped 4 Nov 2026) with "no signatures or checksums on what is installed", no sandbox, no capability diff, repo-granular unsigned revocation and no shared discovery [S5][S9] (§3).
4. **Totem's answer is a different trust unit, not a better store:** immutable digest + TUF threshold metadata + Sigstore provenance + a deterministic capability diff that is silent when nothing widened and asks the owner when anything did (SI-14, SI-15, SI-21, SI-29), plus a signed matcher catalog evaluated locally so the registry never learns what a home has (SI-6, SI-16) (§3.4–§3.6).
5. **HomeKit is two ordinary Adapters over one clean-room codec.** `totem-hap-wire` (TLV8, SRP-6a, Pair-Setup/Verify, 1024-byte ChaCha20-Poly1305 records, HAP HTTP, `EVENT/1.0`) is ~3–4 kLOC (*estimate*) on RustCrypto + `mdns-sd`; `adapter-homekit-bridge` and `adapter-homekit-controller` are Principle 4 made literal. The three interop killers are named and testable: `sf` bit 0, Read/Write key direction, and the HAP-style SRP proof (§4).
6. **`totem-core` is a pure push-step kernel.** `ingest(&[Ingress]) -> Outcome`; no executor, clock, entropy, socket or file below the host crates; nondeterminism is data. That makes one kernel build for native, `wasm32-unknown-unknown`, `wasm32-wasip2` and (canary) `wasm32-wasip3`, enforced by ten CI gates including a bare-metal `check` as the OS-leak canary (§5 Part A).
7. **You cannot nest Wasmtime inside `wasm32`.** WASM-hosted Totem is a statically composed artifact (WAC), not a loader; user-installed Adapters are a native-Hub feature (§5.5.3).
8. **Hosting is one artifact packaged five ways:** static `totemd` → distroless OCI → immutable A/B microVM appliance (Proxmox `qcow2`, Firecracker, Apple Virtualization.framework) → split Hub + Edge radio nodes → browser playground and Workers/Durable Objects peer. Rung 4 exists because USB passthrough is the recurring failure everywhere else (§5 Part B).
9. **Honest weaknesses:** catalogue size (6,158 catalog repos vs zero) and UX maturity, approval fatigue, radio isolation is per-tier, the HAP specification's non-commercial licence, WASI 0.3 churn, and three phase-order disagreements between this roadmap and [architecture.md](./architecture.md) §7.3 that need a founder decision (§6).
10. **Next 90 days:** freeze the six primitives, land the kernel crate split and CI gates, ship the read-only mirror with ≥95 % mapping and zero write-back, and keep the public registry closed (§7).

### 1.1 Principles and Rules alignment note

| Principle / rule | How this roadmap honours it | Where it is tense (see §6.2) |
|---|---|---|
| P1 Everything is an Adapter | Every pillar lands as Flow → Adapter → Schema; HomeKit, registry client, storage, backup, MCP, voice are all Adapters over the public API | The mirror re-exposes another system's model (T3) |
| P2 Adapters stack | `adapter-matter` owns a server child; HomeKit bridge shards are child Adapters; grant attenuation is monotone (SI-18) | — |
| P3 Core is an event stream | Kernel is `Ingress → Action`; views, API, MCP, CLI are Adapters | Imported history vs native history (T6) |
| P4 In, out or both | Bridge (output) and controller (input) HomeKit Adapters; mirror in, lease-gated out | — |
| P5 Push or pull hidden | Phase 0 gate: byte-identical Flow inputs from push and polled sources | Video streams are handles, not values (T4) |
| P6 Generalise to Things | No device word in `totem-core`; HAP service mapping lives in `totem-hap-model` | Agents need semantics (T5) |
| P7 Aggregate → control → anything | Phase 0 mirror (aggregate) → Phase 1 control → Phase 3 agents | — |
| P8 Server knows nothing | `realtime` zero-storage profile is a CI gate; pairing tables, rollups, backups are removable Adapters; keys in `vault.sealed` | Energy forever-statistics and backups stretch the principle (T1) |
| P9 No UI in core | One generated client; panels are Phase 4 separate-origin Adapters | A daily-use client needs layout data somewhere (T2) |
| P10 Agent-first | Session taint (SI-11), host-rendered approvals (SI-27), actuation ledger (SI-23) before any voice hardware | Phase placement disputed (D-3) |
| P11 Rust core, OpenCode-shaped | Directed crate DAG, schema-first generated surfaces, drift checks | Two crate DAG proposals to reconcile (D-5) |
| P12 Never copy code | `totem-hap-wire` from public protocol facts; no HAP framework adopted; HA described in prose | HAP spec licence limits productisation (R-4) |
| RULES placement ladder | Nothing in this roadmap requires a Core ADR except freezing the kernel API itself; every new capability stops at "new Adapter" or "new Schema" | Kernel `Ingress`/`Action` surface is a core decision record (§7.4) |

---

## 2. Home Assistant 10-pillar parity scorecard and 80/20 hill-climb roadmap

**Baseline.** Home Assistant current release 2026.11.3 (2026-11-23 patch) [S6][S45]. Average reporting install: 417 states, 30 integrations, 14 automations [S1]. "Repo NN" below means `research/topics/NN-*.md` in this repository.

### 2.1 Master 10-pillar parity matrix

| # | Pillar | HA 2026 baseline | Top HA pain points | Totem placement (RULES.md ladder) + execution tier | Target posture | 80/20 impact (1–10) |
|---|---|---|---|---|---|---|
| **1** | **Core / event bus and state model** | One Python asyncio process holds every integration; `State` is an immutable record (≤255-char state string, JSON attributes, three timestamps, a `Context`); `unavailable` ≠ `unknown`; the state machine **forgets at restart** and `.storage` registries (entity/device/area/floor/label/category/issue) remember identity [S34]. 2026.11 rewrote entity naming as a **backward-incompatible** change [S6]. | State is derived truth rebuilt every boot; display naming sits inside identity; 44 entity platforms with closed enums (62 sensor / 29 binary-sensor device classes, repo 03); service calls are RPC verbs, not Events; the recorder is the only durable memory. | **Core** — the only place the six primitives live. No new primitive: Event = fact, Path = mutable mount on immutable `ThingId`, Schema = versioned payload, `retained` Schema = last value in bus RAM. | **Leapfrog** on model, **parity on feel**: last values survive an Adapter restart and a late subscriber without a recorder. | **10** — everything sits on it; smallest surface (bus, Path tree, Schema registry, grant check, supervisor), highest leverage. |
| **2** | **Protocols (7)** | Matter 42.4 %, Thread 38.3 %, MQTT 48.1 %, ESPHome 27.6 %, ZHA 25.2 %, HomeKit Bridge 16.7 %, HomeKit Device 14.6 %, Z-Wave JS 8.0 %, ONVIF 5.3 %, Stream 2.3 %, go2rtc 0.4 % [S1]. HA runs a **separate Matter Server process** [S24], a separate **Z-Wave JS server** [S27], zigpy under ZHA [S26], an MQTT *client* only [S28], a protobuf/Noise ESPHome client [S29]. | Shared dependency closure; radios bound to one host; one 802.15.4 radio is *either* Zigbee or Thread (repo 29); cameras are a three-part bolt-on (ONVIF + FFmpeg/LL-HLS + go2rtc). | **Adapter** each, stacked: `adapter-matter` owns a `matter-server` child; `adapter-zigbee` a coordinator child; `adapter-zwave` a `zwave-js-server` child; `adapter-esphome`, `adapter-mqtt`, `adapter-homekit-*`, `adapter-onvif`. **Tier 2** for anything holding a Python/Node stack, a radio or a LAN listener; **Tier 1/0** for Rust-native MQTT, ESPHome, ONVIF control. | **Parity** per protocol; **leapfrog** on isolation (one protocol crash never touches another Thing) and stacking. | **9** — but unequal: MQTT + ESPHome + mirror first; ONVIF last. |
| **3** | **Marketplace / registry and discovery** | HACS became the built-in **Marketplace** in 2026.11; 344,720 reporting installs = 58.1 % [S1][S4][S6]. Docs: content "can access your home, your data, and the system", "Nothing published in the Marketplace is tested, audited, or supported" [S4]. Core closed to new integrations 2026-12-01 [S5]. 7,489 custom domains reported; the legacy `hacs` custom domain is still reported by 138,191 installs (23.3 %) [S2] (RV-4). | Unaudited code at the trust root; a custom integration can shadow a built-in domain [S4]; quality scale covers 26.1 % of the catalogue (repo 26) [S44]; no Marketplace discovery [S5]; no signature, capability diff or sandbox. | **Adapter** (`trust.client` on the hub; registry is a separate service) + **Schema** (manifest, capability diff, matcher catalog) + **Core** only for grant enforcement. Discovery = input Adapter emitting `discovery.candidate@1`; only a claim creates a Thing (repo 24). Verifier is Tier 0. | **Leapfrog** — the wedge. | **6** — near-zero household value today, large ecosystem value later; deliberately late. |
| **4** | **Automations / Flows** | Triggers/conditions/actions, Jinja2 templates, scripts, blueprints, traces; UI automations stored as YAML [S36][S37][S38]. 2026.11 added "triggered by" filters, traces into called scripts, per-integration live logs and an Action history with cause and context ID [S6]. 243 documented breaking changes across 23 releases, 45 in 2026.11 (repo 26). | YAML vs UI split; untyped string templates; bounded post-hoc traces; no simulate-before-activate; no durable user-space timers; entity-id coupling. | **Flow** (data: Routes + pure reducer `step(state, event, ctx) -> (next_state, Vec<Effect>)`, versioned, canonical CBOR). Flow engine is an **Adapter (Tier 1)**; timers via a clock Adapter + `CommitStore` (Tier 2). | **Leapfrog** on determinism and `totem flow simulate`; **parity** on trigger/condition/action vocabulary for import. | **9** — "it does things for me" is the product, and replayable Flows make Principle 10's audit trail true. |
| **5** | **Dashboards / clients** | Sections dashboards, drag-and-drop, themes, Marketplace custom cards; 2026.11 added copy/paste sections and self-filling automatic sections [S18][S6]. Frontend on 92.8 % [S1]. | UI and state model co-designed (2026.11 renames broke layouts); custom cards are unaudited same-origin code; no headless story. | **Adapter** clients over one generated API (Principle 9). Third-party panels = separate-origin, Tier 1-sandboxed Adapters with their own Grants. | **Parity of outcome**; **non-goal**: Lovelace compatibility. | **5** — ship one good generated client in Phase 0, then stop. |
| **6** | **Voice / Assist / MCP and proactive agents** | Assist pipelines: wake word → STT → conversation agent → TTS over **Wyoming** [S19][S20][S47][S48]; Voice Preview Edition reference hardware [S21]. Reporting installs: HA Cloud 28.2 % [S50], Wyoming 9.9 %, Google GenAI 6.6 %, OpenAI 4.1 %, Ollama 2.5 % [S1]. HA is an **MCP server** (device control + admin-only tool set) [S10] and an **MCP client** [S11]; 2026.11 lets an assistant list and reload integrations and call actions through its LLM tool API [S6][S49]. | Reactive, not proactive; coarse LLM access (admin tokens, exposed-entity lists); no session taint — an injected page and a door unlock share a trust domain; approvals are UI, not policy. (A worker claim that MCP sampling/roots were deprecated on 2026-07-28 is *unverified*, RV-30.) | **Adapter + Grant**: `adapter-wyoming` (Tier 2 audio), `adapter-mcp` (Tier 1, generated tool surface); an agent is a **principal with Grants**. Enforcement point in core, policy in the policy Adapter; session taint SI-11, approvals SI-27, actuation ledger SI-23 (RV-2). | **Leapfrog** — the thing HA cannot copy quickly. | **6** — strategic, modest current household value; no wake-word hardware. |
| **7** | **Presence / mobile companion** | `mobile_app` 86.0 % (509,984), `person` 99.6 %, `zone` 24.0 % [S1]. OAuth registration, per-device webhook, local WebSocket or cloud push; iOS significant-change location (≥500 m, ≤ every 5 min), Android 15-minute batches (repo 09) [S39]. Actionable notifications, CarPlay, Android Auto [S40][S41][S42]. | Presence is a merged guess; GPS slow and lossy; location stored by default and readable by automations and LLMs; no per-purpose consent. | **Adapter**: `adapter-mobile` (reverse client Adapter; Tier 2 for APNs/FCM credentials) + `adapter-presence` (Tier 1 fusion → `presence@1`). Raw location is an **`ephemeral` Schema** (RULES.md rule 4, SI-12). | **Parity** on delivery; **leapfrog** on privacy (coordinates never leave the presence Adapter). | **8** — highest reach of any optional feature; cheap because it reuses the generated API. |
| **8** | **Energy / statistics / long-term history** | Recorder: 10-day raw retention, 5-minute short-term and hourly long-term statistics kept forever [S33][S35]. Engines among 588,286 reporting one: SQLite 563,784 (95.8 %), MariaDB/MySQL 20,103, PostgreSQL 4,399 [S1]. Energy dashboard configured on **251,900** installs (42.5 % of integration-reporting, 43.2 % of the 582,890 statistics-reporting installs, RV-4) [S1][S16][S17]. | Storage is a dependency of history/logbook/energy; engine migration unsupported; only `sensor` + `state_class` yields statistics; SD-card wear. | **Adapter only** (Principle 8): `storage.rolling` **EventSink** (Tier 2, SQLite WAL, 14 days), `energy.rollup` transform Adapter (5 min / 1 h, deterministic, replayable), `energy.tariff` Adapter. | **Parity** on the dashboard outcome; **leapfrog** on the zero-storage profile and rollups derived from Events. | **8** — strongest demand signal for an optional feature; forces the `EventSink` contract to be right. |
| **9** | **Backups / snapshots / upgrades** | Encrypted backups by default since 2025.1, schedules, retention, pluggable locations [S12][S13]; 2026.11 added local-disk storage and restore without a temporary full copy [S6]. Backup on 95.8 % [S1]. HAOS updates via **RAUC, two boot slots**, fallback to the previous slot [S14][S15]. | Snapshot of one monolith; no per-integration rollback; all-or-nothing restore; monthly breaking application train. | **`CommitStore`** (Tier 2 Adapter, synchronous atomic); `backup.snapshot` Adapter (encrypted, signed, content-addressed, per-Adapter granularity); config-as-code export is a Flow/config. The OS A/B image is packaging (§5.9), outside the Adapter tier model (RV-2). | **Parity** on "restore my house in 20 minutes"; **leapfrog** on per-Adapter rollback + capability diff on update + GitOps export. | **7** — low glamour, fatal absence; cheap once `CommitStore` exists. |
| **10** | **HA compatibility bridge** | WebSocket API, REST, webhooks (repo 26); 1,453 documented integrations / 1,451 index entries [S45][S46]; cloud long tail: Cast 51.0 %, Tuya 29.5 %, Shelly 25.5 %, Hue 15.8 %, Reolink 11.3 % [S1]. | The catalogue is moat and burden: 43.3 % hubs, 233 of 1,003 hub/device/service entries without a config flow [S43], 271 legacy YAML-only (repo 01, repo 26). | **Adapter**, cheapest first: (a) `adapter-mqtt-ha-discovery` (Tier 1); (b) `adapter-ha-link` (Tier 2, token held by the vault/broker Adapter) mirroring states/registries/services; (c) `adapter-ha-host` (Tier 2 real-core Python worker) for the unported tail. **Authority is per Thing** via an authority epoch (SI-30). | **Leapfrog as a migration strategy**: mirror → absorb → cut over. | **10** — highest value per build-week in the programme. |

### 2.2 Protocol sub-matrix (all 7)

| Protocol | HA signal (% of 593,244 [S1]) | HA implementation | Totem Adapter and tier | Wave |
|---|---|---|---|---|
| **MQTT** | **48.1 %** (285,573). Carries Zigbee2MQTT, Tasmota, ESPHome-over-MQTT, DIY. | Client, not broker; discovery topic grammar `<prefix>/<component>/[<node>/]<object>/config` + JSON; availability via birth/will; retained configs create ghosts [S28]. | `adapter-mqtt` **Tier 1** (broker credentials via `auth.broker`, never core); `adapter-mqtt-ha-discovery` is a *decode* Adapter turning discovery payloads into Schemas. | **1, first** |
| **ESPHome** | **27.6 %** (163,793). | Native API: protobuf over TCP, optional Noise, entities enumerated once, states pushed [S29]. | `adapter-esphome` **Tier 1**: pure client, no radio, no privilege — the ideal Tier 1 proof. | **1** |
| **Zigbee** | ZHA **25.2 %** (149,266); Zigbee2MQTT households hide inside MQTT. | zigpy host stack over EZSP/ZNP/ZBOSS/Spinel firmware [S26]; interview-then-quirk translation (repo 04). | Via `adapter-mqtt-ha-discovery` on day one (zero radio code); then `adapter-zigbee` (Tier 2) owning a coordinator child, ZCL clusters → Schemas with no per-model table. | **1 (via MQTT), 2 (native)** |
| **Matter / Thread** | Matter **42.4 %** (251,295), Thread **38.3 %** (226,960), OTBR **7.1 %** (42,306). Near-equality suggests they travel together (*inferred*). | Separate Matter Server process over WebSocket [S24]; Thread needs a border router [S25]; PASE + attestation, multi-admin by fabric (repo 06) [S52]; Matter 1.5 cameras over WebRTC [S6]. | `adapter-matter` (Tier 2) owning a `matter-server` child; later a Rust controller (`rs-matter` is young, repo 06). `adapter-thread` is mostly observation; needs a host-brokered multicast capability (open in the swarm design). | **2** |
| **Z-Wave** | **8.0 %** (47,448) — locks, TRVs, blinds. | Z-Wave JS server over WebSocket; nested command-class encapsulation (S2, Supervision, Multi Channel) [S27][S54] (repo 05). | `adapter-zwave` (Tier 2) owning a `zwave-js-server` child; command class → Schema; encapsulation hidden from Flows. | **2** |
| **HomeKit / HAP** | Bridge **16.7 %** (99,134); Device **14.6 %** (86,863) [S22][S23]. | Both directions: bridge out, controller in; the protocol is Apple-defined [S51]. | `adapter-homekit-bridge` (output) and `adapter-homekit-controller` (input), both clean-room Rust on `totem-hap-wire`; **Tier 2 confined process** for v1, Tier 1 + host LAN broker later (§4.8) (RV-1). | **3** — distribution feature, not load-bearing |
| **ONVIF / RTSP / WebRTC** | ONVIF **5.3 %** (31,301), FFmpeg 2.8 %, Stream 2.3 %, go2rtc 0.4 %, Reolink 11.3 % (66,776). | `onvif` (SOAP control + PTZ) [S30][S53], `stream` (LL-HLS) [S31], `go2rtc` (RTSP/WebRTC restream) [S32]; 2026.11 Labs two-way audio [S6]. | `adapter-onvif` (Tier 2, control only) + `adapter-media-stream` (Tier 2). **Bytes never enter the bus** — the Event carries a short-lived handle (PRIMITIVES.md invariant 10). Recording is a separate storage Adapter. | **4 (last)** |

**Wave → Phase map (RV-26, reviewer placement, *inferred*):** Wave 1 = Phase 1; Wave 2 = Phase 2; Wave 3 = `totem-hap-wire` vectors in Phase 1, `adapter-homekit-bridge` in Phase 2, `adapter-homekit-controller` in Phase 3; Wave 4 = Phase 4.

### 2.3 Ranked 80/20 hill-climb order

Ranked by value per build-week; dependency order breaks ties.

| Rank | Pillar | Phase | Why here |
|---|---|---|---|
| 1 | Core / event bus and state model | 0 | Nothing is testable without it; small surface. |
| 2 | HA compatibility bridge (mirror) | 0 | One WebSocket client buys the whole catalogue. |
| 3 | Protocols — MQTT + ESPHome | 1 | The device speaks a real schema, so the Adapter is thin; on-ramp for Zigbee2MQTT. |
| 4 | Flows | 1 | Without automation Totem is a viewer; pure reducers + `simulate` are the audit story. |
| 5 | Presence / mobile companion | 1→2 | 86 % reach; makes the system feel alive. |
| 6 | Energy / statistics / history | 2 | 42.5 % adoption of an optional dashboard; forces the `EventSink` contract. |
| 7 | Protocols — radios (Zigbee, Z-Wave, Matter/Thread) | 2 | Things, Flows, history and presence exist, so a radio Adapter has somewhere to land. |
| 8 | Voice / Assist / MCP and agents | 3 | Needs Grants, taint, approvals and the ledger first. |
| 9 | Backups / snapshots / A/B upgrades | 3 (MVP in 1) | `CommitStore` exists from Phase 0; snapshot + restore is then a fortnight. |
| 10 | Marketplace / registry and discovery | 4 | Only meaningful once third-party Adapters and the trust substrate exist. |
| 11 | Dashboards / client panels | 4 | One generated client ships in Phase 0; configurable dashboards are an infinite surface. |

#### Phase 0 — "Spine + Mirror" (months 0–3)

**Build:** six primitives frozen; Event envelope with bus-owned causality/time (SI-24) and `ThingId`; `retained` Schemas; grant checks; supervisor; Rust-first schema codegen → OpenAPI 3.1 + TypeScript client + CLI + MCP catalog; `realtime` zero-storage profile; `adapter-ha-link` **read-only mirror**; `adapter-mqtt-ha-discovery` skeleton; one generated web view + CLI.

**Exit gates (all in CI):**

1. Core boots with **every** storage Adapter removed and serves retained values to a late subscriber (Principle 8).
2. The mirror maps **≥95 %** of a real household's entities to Things/Schemas with **zero write-back** (*target*; equals [architecture.md](./architecture.md) §7.2 Phase 0).
3. A forged `trace_id`/`caused_by`/timestamp from an emitter is ignored by the bus (fuzz target, SI-24).
4. Push/pull equivalence: a pushed source and a polled source produce byte-identical Flow inputs.
5. Killing and restarting `adapter-ha-link` mid-stream loses no retained Schema and duplicates no Event.
6. `totem api` and the MCP tool list are generated from the same schema IR; stale generated code fails CI.

#### Phase 1 — "Absorb the cheap majority" (months 3–6)

**Build:** `adapter-mqtt` + `adapter-mqtt-ha-discovery` GA (Zigbee2MQTT, Tasmota, ESPHome-over-MQTT); `adapter-esphome` (Tier 1) GA; Flow engine with `simulate --since 14d`; `adapter-mobile` (notifications + sensor/location ingest); `backup.snapshot` MVP; `totem-hap-wire` test vectors (§4.10).

**Exit gates:**

1. A real Zigbee2MQTT bulb and a real ESPHome unit are mirrored, controlled, and survive a Totem restart with correct retained state.
2. A Flow authored as data runs identically in `simulate` and live against the same 14-day Event log, with an identical `flow.run.*` transcript.
3. A Flow cannot write to a Thing still owned by HA (authority epoch = 0 → rejected with a security-lane Event).
4. Actionable-notification round trip: a button press on a phone produces a request Event whose `caused_by` points at the notification.
5. Restore from an encrypted snapshot onto a clean image in **≤ 20 minutes** (*target*) with no manual file copying.
6. Seven days of dual-running against HA show **no duplicate actuation**.

#### Phase 2 — "Own the radios and the meter" (months 6–12)

**Build:** `adapter-zigbee` (native), `adapter-zwave`, `adapter-matter`; `energy.rollup` + `energy.tariff`; `storage.rolling` EventSink (14-day default); per-Thing authority handoff in the client; `adapter-homekit-bridge`.

**Exit gates:**

1. Zigbee/Z-Wave/Matter Things are controlled natively; killing one protocol's Tier 2 process leaves the other two fully functional.
2. Energy parity: grid/solar/battery/gas/water with cost, reconstructed **from the Event log** — delete the rollup tables, rebuild, get the same numbers.
3. Rollup replay is deterministic: same input Events → byte-identical 5-minute and 1-hour rows.
4. A Thing can be flipped from HA authority to Totem authority and back, with an audit Event each way and no lost history.
5. 14 days of shadow running: replay divergence below an agreed threshold (*to be set after measurement*).

#### Phase 3 — "Agent-first operations" (months 12–18)

**Build:** `adapter-mcp` (generated tools, read/write split, per-tool Grants); `adapter-wyoming` (STT/TTS/wake word as separate Tier 2 services); full backup/restore + A/B image upgrade + GitOps export; `adapter-homekit-controller`. Session taint, host-rendered approvals and the actuation ledger are *exercised end-to-end* here; [architecture.md](./architecture.md) §7.3 builds their enforcement in Phase 0 (D-3).

**Exit gates:**

1. A session that ingested untrusted text (a web page, a camera transcript) **cannot** unlock a door with constant arguments (SI-11).
2. Every agent action appears in the audit trail with cause, Grant and settlement (SI-19).
3. An approval prompt is rendered by the *host* client, not the agent (SI-27); a denial is a normal settlement Event.
4. OS/application upgrade to the inactive slot with automatic fallback on failed boot, verified on reference hardware.
5. A restore from Phase 1's snapshot still works after three Schema majors.

#### Phase 4 — "Clients and ecosystem" (months 18+, only if earned)

**Build:** configurable dashboards + sandboxed third-party panels; public signed registry (all six gates of [security-model.md](./security-model.md) §7.3; Gate 5 advisory — RV-3); camera stack last; `adapter-ha-host` for the Python long tail (D-2).

**Exit gates:**

1. No public registry opens before sandbox + registry-run reproducible rebuild + capability diff + signed identity + revocation exist ([security-model.md](./security-model.md) §7.7).
2. A malicious panel can read only its granted subtree — proven by an attempt to reach another Thing.
3. Camera live view works without one video byte transiting the bus.

### 2.4 Intentional non-goals (what Totem refuses to copy)

1. **The 1,400-integration catalogue.** Write the protocols that matter; mirror the rest.
2. **A default-on recorder.** Storage is a visible, removable Adapter; the zero-storage profile is CI-tested.
3. **YAML as the config of record.** Config is a Schema rendered by a client, with import/export for Git users.
4. **Entity domains in core.** Device words fail a lint.
5. **Lovelace/card compatibility.** No custom-card API, no frontend extension ABI.
6. **In-process third-party code.** Ever. The Marketplace warning is the design brief [S4].
7. **A monthly breaking-change train.** Schema majors + deprecation window + machine-readable compatibility report.
8. **"Admin token = full house" for agents.** Grants, taint and approvals, or no agent.
9. **An NVR.** Cameras are an Adapter and a storage consumer.
10. **The deprecated install types.** No interpreter-in-venv, no "Supervised". One artifact (`totemd`) packaged per §5 Part B (D-6).

---

## 3. Home Assistant Marketplace (Sep–Dec 2026) vs Totem Signed Adapter Registry

*Home Assistant facts are verified against §8 sources unless labelled. The Totem column is design, not shipped code.*

### 3.0 Bottom line

1. **The absorption is real and smaller than the announcement implies.** Marketplace is HACS copied into Core in one PR (`+60,793 −6`, 120 commits); the domain was renamed `store` → `marketplace` and the catalog (`hacs/default`, `data-v2.hacs.xyz`) kept unchanged [S9][S6].
2. **The 1 December freeze is a supply-side admission:** "Starting today, we are no longer accepting new integrations into Home Assistant Core… The simple truth is we can't keep up." [S5]
3. **The gap is where Totem's thesis sits.** HA says discovery is "the most obvious" missing piece [S5]; the merged PR says "There are no signatures or checksums on what is installed" [S9]; the security docs say a custom integration "is Python in the same process as Core, and can do everything Core can" [S64].
4. **Marketplace is competent about *files*, not *artifacts*:** placement, size (100 MiB / 50,000 members), YAML safety, README sanitising, path containment, post-write loadability, and a file backup to undo a failed write. None of that is provenance, capability control or isolation.
5. **Revocation exists but is repo-granular and unauthenticated** (§3.3.6).
6. **The catalog is a ~5.1 MB unsigned JSON dump behind a CDN**, regenerated every 4 h, read every 6 h per hub; no digest, no signature, no matcher data [S76][S69].
7. **Totem's counter-design is a different trust unit** (§3.4–§3.5), and **discovery is solvable without phoning home** because matching is a data problem (§3.6).
8. **Isolation removes the two most expensive lifecycle taxes** — shared-Python dependency conflict and "restart everything to reload one integration" [S65].
9. **The honest competitive risk is catalogue and UX, not architecture:** 58.1 % of reporting installs and 6,158 catalog integration repositories [S1][S4][S76] (RV-8).

### 3.1 Verified timeline

| Date | Event | Evidence |
|---|---|---|
| 2 Sep 2026 | **2026.9** release: no Marketplace or HACS mention (text search) | [S8] |
| 28 Sep 2026 (18:22 UTC) | PR **#183502 "Add Marketplace integration"** opened by `frenck`, branch `frenck/marketplace`, 120 commits | [S9] |
| 1 Oct 2026 (13:53 UTC) | Merged by `balloob` into `dev`; diff **+60,793 −6** | [S9] |
| 7 Oct 2026 | **2026.10** release: no Marketplace or HACS mention | [S7] |
| 4 Nov 2026 | **2026.11** ships Marketplace under Settings; HACS migrated on first start; a separate HACS install stops working at 2026.11 | [S6] |
| 24–25 Nov 2026 | Contributor docs updated: ZIP cards (2026.12), README exclude markers (2026.12), `persistent_directory`, validation tables | [S55] |
| 1 Dec 2026 | **Core freeze**: new integrations by invitation only; bulk closure of open new-integration PRs | [S5] |

**RV-6 — note for the owner of [architecture.md](./architecture.md) §2.4:** that table says "Sep 2026 — Marketplace PR #183502 merges". Precisely: **opened 28 Sep, merged 1 Oct, shipped 4 Nov**. Downstream conclusions are unaffected.

| Party | Before 2026.11 | After 2026.11 | After 1 Dec 2026 |
|---|---|---|---|
| **Author** | Install HACS, PR to `hacs/default`, wait months | Same catalog and `hacs.json`; new: `version` + `issue_tracker` required, `categories` recommended, `persistent_directory`; HACS action + hassfest must pass | Marketplace is the default route; Core by invitation only |
| **User** | Install HACS manually | Built in; no GitHub account for catalog installs; update entities beside Core updates; first install can skip the restart | Same; the discovery gap becomes visible |
| **Core maintainer** | Review every integration PR | Still reviews Core; Marketplace installs out of scope | Queue closed by policy; review pressure moves to `hacs/default` (574 open PRs, oldest 9 Mar 2026, per [architecture.md](./architecture.md) §2.3) [S73] |

**The structural irony:** the freeze closed the only channel with a trust process (human review + pinned requirements + release train) and redirected supply to the channel with none. HA says so: "Not completely, and we won't pretend it is." [S5]

### 3.2 Exact Marketplace mechanics

#### 3.2.1 Repository contract — `hacs.json`

Read from the repository root **for every version installed**; no install or update without it. The read set is defined in source [S67] and documented in [S60].

| Key | Type | Marketplace behaviour |
|---|---|---|
| `name` | string | Display name; required by the catalog |
| `content_in_root` | bool | Content in repo root instead of `custom_components/<domain>/`; for plugins the file is then looked for only in root |
| `zip_release` | bool | Install from a per-release ZIP asset named by `filename`; integrations only, **refused for templates**; dashboard cards use `<name>.zip` instead |
| `filename` | string | File to install (plugin/template) or ZIP asset name; required for templates |
| `persistent_directory` | string | Folder inside the integration preserved across updates |
| `homeassistant` | string | Minimum HA version; `b0` suffix admits betas; honoured only for repos with releases |
| `hide_default_branch` | bool | Stops offering the default branch as a version |
| `hacs` | string | Minimum HACS version — **read but not compared** |
| `country` | string/list | Used by the catalog; **not by the Marketplace** |

Wrong-typed values are **dropped with a warning**; `"true"` as a string reads as boolean; unknown keys are ignored. **`render_readme` is not in the documented key set** as of 1 Dec 2026 — any claim that it is live is *unverified* (RV-9).

#### 3.2.2 `custom_components/<domain>/manifest.json`

Built like a Core integration, except **`version` is mandatory** and **`issue_tracker` is required by the catalog**. The manifest is read **before any code loads** — the one genuine security property in the chain [S63][S57].

| Key | Role |
|---|---|
| `domain` | Folder name and identity; lowercase letters, digits, `_`, `-`; immutable |
| `name` | Display name |
| `version` | Required outside Core; must equal the release tag |
| `documentation`, `issue_tracker` | Links; `issue_tracker` required by the catalog |
| `codeowners` | GitHub handles; required by HACS [S74] |
| `requirements` | Exact-pinned pip specs installed into HA's own Python environment before load |
| `dependencies` | Other integrations that must be set up first |
| `iot_class` | `local_polling`, `local_push`, `cloud_polling`, `cloud_push`, `assumed_state` — a **data-flow label, not a permission** |
| `config_flow`, `single_config_entry` | UI setup |
| `integration_type` | `device`, `hub`, `service`, `helper`, … |
| `categories` | One to three catalog categories; unknown fails the HACS action |
| `zeroconf`, `ssdp`, `dhcp`, `usb`, `bluetooth`, `homekit` | Discovery matchers — consumed **only** via Core-generated tables (§3.3.1) |

#### 3.2.3 The catalog

- **Upstream:** `hacs/default`, one JSON list per type (`integration`, `plugin`, `theme`, `template`, plus legacy types the Marketplace does not install). Additions are alphabetically sorted PRs with a 16-check automated review; new additions "take months" [S59][S73][S75].
- **Serving:** `data-v2.hacs.xyz`, measured 1 Dec 2026 (re-measured in review) [S76]:

| Path | Size | Entries |
|---|---:|---:|
| `integration/data.json` | 4,187,526 B | 6,158 |
| `plugin/data.json` | 832,717 B | 1,370 |
| `theme/data.json` | 73,088 B | 136 |
| `template/data.json` | 7,052 B | 12 |
| `critical/data.json`, `removed/data.json` | tiny | list of `{repository, reason, link}` |

- **Entry fields (integration):** `description, domain, etag_releases, etag_repository, full_name, last_commit, last_fetched, last_updated, last_version, manifest{name,country}, manifest_name, open_issues, prerelease, stargazers_count, topics, downloads, categories, connectivity`. **No digest, signature, size or capability field.**
- **Transport:** CDN-fronted (`server: cloudflare`, `cache-control: max-age=2678400`); conditional GET via ETags.
- **Rate-limit strategy:** catalog versions install from the release asset or version archive **without the GitHub API**; only non-catalog versions and link-added repos use the API (refresh every **48 h**, GitHub connection needed) [S4][S83].
- **Cadence:** catalog regenerated every **4 h**; hub reads at start and every **6 h** (category fetch, removed and critical handling); 48 h for custom repos [S69].
- **Mirrors:** a selectable "Download source" profile (community mirrors and a third-party relay as last resort) [S68]. Release notes: "Everything the Marketplace downloads then goes through whoever runs that mirror… Only pick a download source you trust." [S6]

#### 3.2.4 Release and artifact fetching

1. Version = tag of the latest **published GitHub release**; no releases ⇒ latest default-branch commit shown as a short hash [S58].
2. Source preference: release ZIP asset (`zip_release`), release archive of the tag, or repository tree; plugins: `dist/`, root, release asset, or `<name>.zip` (2026.12+); themes/templates: single file [S61].
3. Extract into `config/custom_components/<domain>/` (or `www/community/<repo>/`, `themes/<file>/`, `custom_templates/`).
4. **Limits:** 100 MiB per download and per unpacked archive; 50,000 members; traversal and containment checked; themes parsed without YAML tags; READMEs sanitised [S66][S62].

#### 3.2.5 Install and update flow

- **First install** of an integration with a config flow loads **without a restart** (2026.11 loader change). **Updates always need a restart**; a `restart_required_<repo>_<version>` repair is raised [S6][S56].
- **Post-write validation:** manifest domain match, loader accepts the version, theme YAML valid, template UTF-8/size, plugin module present; on failure the files are put back from a backup folder [S62].
- **`requirements` are pip-installed into HA's own environment before load.** The FAQ attributes "almost all" dependency problems to custom integrations and prescribes restart / update / restore a **whole-system backup** [S65].
- **Downgrade guidance:** "Do not use this option to return to an earlier version after an update. Restore a backup instead." [S4]

**Summary:** file-level atomic-ish install; no artifact-level rollback; no runtime version pinning; the restart is a Core restart.

### 3.3 Six structural failure modes

#### 3.3.1 No Core auto-discovery for Marketplace integrations

`script/hassfest/zeroconf.py` iterates the **Core** integration set and writes `homeassistant/generated/zeroconf.py`, a static service-type → domain table; the same pattern yields `ssdp`, `dhcp`, `usb`, `bluetooth` tables [S71][S72]. A custom component's matcher keys are validated but **not merged into the runtime tables** (*inferred* from the generated-table architecture plus HA's own statement; the loader was not audited for a dynamic merge path). HA: "Discovery is the most obvious one… We are working on closing gaps like that." [S5] A Marketplace integration can still open its own sockets; it cannot join the shared, deduplicated, one-scanner-per-transport discovery.

#### 3.3.2 No signatures, checksums or artifact provenance

- "GitHub serves the files over HTTPS. There are no signatures or checksums on what is installed." [S9] The listed guards are admin-only commands, folder containment, size limits, YAML-tag refusal, README sanitising, token hygiene — file safety, not artifact identity.
- The catalog carries `last_version` and ETags only; nothing pins "the bytes that passed review last week".
- Tags and releases are mutable; a compromised maintainer account, transferred repository or hijacked PyPI dependency reaches every updater silently.
- Mirrors move the trust boundary to "whoever runs that mirror"; a compromised CDN could rewrite the catalog and `critical/data.json`.
- The freeze post's "sign in and submit your integration directly, like other app stores" is **publisher login**, not artifact signing [S5].

#### 3.3.3 Zero sandboxing

"Code that runs inside Home Assistant is trusted fully. A custom integration is Python in the same process as Core, and can do everything Core can." [S64] Consequences: read `.storage/core.config_entries` (cloud and OAuth refresh tokens), read `configuration.yaml` secrets, open LAN sockets, scan the network, write anywhere the process can, block the event loop, crash the process.

#### 3.3.4 No capability diff on update

The only declared surface is `requirements` plus loose labels (`iot_class`, `integration_type`). Nothing declares hosts, radios, secret names, filesystem roots, event schemas or limits; nothing diffs v(N−1) → v(N). The update dialog shows **publisher-written release notes**; an automation can install updates unattended [S4].

#### 3.3.5 Shared Python dependency conflicts and the restart tax

One interpreter, one `site-packages`, `requirements` resolved per integration at setup; two integrations pinning different versions of one library is unsupported [S65]. Every code change needs a full Core restart; no per-integration rollback, canary or A/B. (Core integrations avoid this with one tested dependency set per release; the Marketplace has no such coordination.)

#### 3.3.6 Revocation is coarse, unsigned and version-blind

**Exists:** `removed/data.json` (no longer offered; installed copies keep working) and `critical/data.json` (`{repository, reason, link}`; "the Marketplace uninstalls it immediately and restarts Home Assistant") [S70][S76]. **Missing:** version ranges, severity, capability scope, signed metadata, transparency log, local policy ceiling, offline freshness model. So it is **too blunt for safety-critical code** (a false positive remotely deletes an integration driving a heater, and the home restarts) and **too powerful for an unauthenticated channel** (an unsigned list fetched from a CDN or mirror is a remote-uninstall primitive). Stated precisely: **HA has a repo-level kill switch with no cryptographic authority and no version granularity.**

### 3.4 Side-by-side matrix

| # | Axis | HA Marketplace (Dec 2026) | Totem (proposed) |
|---|---|---|---|
| 1 | Unit distributed | GitHub repo, mutable tag/release | Immutable OCI/WASM artifact, content digest |
| 2 | Version identity | Version **string**; no digest | `targets[adapter@version].digest == attestation subject == served bytes` (SI-21) |
| 3 | Publisher identity | GitHub account; no lineage binding | Domain/OIDC-verified identity + **key-continuity lineage** bound to a genesis key (SI-29) |
| 4 | Signatures | none | TUF threshold roles + Sigstore keyless bundle + Rekor inclusion proof [S77][S78] |
| 5 | Build provenance | none | Registry-run **two clean rebuilds**, byte-identical to the published digest; SLSA + SBOM (Gate 1, SI-28) [S79][S80] |
| 6 | Declared capabilities | `requirements` + `iot_class` label | Typed `adapter.toml` Grants + WIT imports + closure fingerprint (SI-15) |
| 7 | Update approval | Release notes; one click or unattended | **Capability diff**: silent if equal/narrowed, owner approval on any widening (SI-14) |
| 8 | Isolation | none, in-process Python | Tier 1 WASI 0.2 component or Tier 2 confined process; no `wasi:sockets` (SI-3) [S81] |
| 9 | Dependency model | shared venv, pip at setup | vendored/hashed per artifact; Tier 2 own namespace |
| 10 | Reload | full Core restart | store swap + lease handoff; no core restart |
| 11 | Rollback | whole-system backup | previous store kept warm; version pointer in `CommitStore`; automatic on health/egress deviation |
| 12 | Discovery | Core only | signed matcher catalog evaluated **locally**; `discovery.candidate@1` (SI-6) |
| 13 | Revocation | repo-level, unsigned, unconditional uninstall | version-ranged, capability-scoped, signed, logged, quorum-gated, local policy ceiling (Gate 6, SI-17) |
| 14 | Offline behaviour | stale catalog ⇒ no new installs | explicit freshness states; local function preserved, egress frozen (SI-17) |
| 15 | Catalog privacy | hub polls a CDN | matcher index is public vendor data; the registry never learns a match (SI-16) |
| 16 | Kill-switch authority | whoever controls the CDN/account | 2-of-3 threshold for anything that stops code; the hub applies, the registry never commands |
| 17 | Time to publish | months for the catalog; instant by link | automated gates, first version in minutes; later versions rate-limited (4 per 30 days per lineage, [security-model.md](./security-model.md) §7.6) |
| 18 | Catalogue / UX maturity | 6,158 integration repos; 58.1 % of reporting installs | starts from zero; must be earned through migration (§3.8) |

### 3.5 Signed registry and the Capability-Diff Gate 2

**TUF metadata (authority).** `root` offline and threshold-held; `targets` holds every `(adapter id, version, digest, closure fingerprint, aggregate verdict, ruleset hash)` plus the revocation list and matcher catalog; `snapshot` prevents mix-and-match; `timestamp` online and short-lived. Bucket targets per namespace so a hub fetches only what it needs [S77].

```json
{
  "schema": "totem.registry.targets@1",
  "version": 4211,
  "expires": "2026-12-08T00:00:00Z",
  "targets": {
    "org.example.hue": {
      "2.3.1": {
        "digest": "blake3:6b1e…",
        "closure": "blake3:9c02…",
        "tier": "verified",
        "gates": { "provenance": "pass", "capability_diff": "pass", "static": "pass", "conformance": "pass", "revocation": "pass" },
        "ruleset": "blake3:77aa…"
      }
    }
  },
  "delegations": { "org.example": ["targets/org.example.json"] }
}
```

**Provenance (attribution).** Sigstore keyless: short-lived certificate bound to an OIDC identity, allowed issuer/repo/workflow-ref, Rekor inclusion proof, signing time inside certificate validity. The in-toto statement binds the **version string** into the subject beside the digest, so a signed older artifact cannot be relabelled [S78][S79].

**Content addressing (truth).** WASM components install by digest; Tier 2 bundles are OCI artifacts by digest; the SBOM subject equals the artifact digest inside the signed statement. Install and every boot re-verify the digest — a compromised mirror can withhold but not substitute.

**Key continuity (update semantics).** A new version is an *update* only if signed by a key in the installed version's continuity chain. A namespace transfer, purchased publisher or unexplained rotation is a **lineage break**: no silent update, matcher quota reset, re-approval required (SI-29).

**Gate 2 (registry side).** For every version: extract the actual WIT world from the binary (`wasm-tools component wit`), canonicalise, hash; diff imported interfaces; diff manifest Grants; reconcile actual vs declared (undeclared import = hard fail; unused Grant = stripped); compute the closure fingerprint as a Merkle root over sorted imports, sorted Grants/limits, the Gate 4 egress-trace hash, the data-use baseline and — recursively — every child's `(id, digest, grant template)`.

```toml
# adapter.toml — clean-room sketch (totem.adapter.manifest@1)
schema   = "totem.adapter.manifest@1"
id       = "org.example.hue"
version  = "2.4.0"
lineage  = "ed25519:9f2c41…"          # genesis key hash; the id is bound to it
license  = "Apache-2.0"
source   = "https://example.org/totem-hue"
entry    = { tier = "wasm", file = "hue.wasm", digest = "blake3:6b1e…" }
kernel   = "^1.4"

[provides]
schemas = ["light.dimmable@1", "power.switch@1"]
paths   = ["/house/hue"]

[discovery]                            # evaluated locally by the discovery Adapter
mdns = [{ service = "_hue._tcp.local.", txt = { bridgeid = "prefix:*" } }]
ssdp = [{ st = "urn:schemas-upnp-org:device:basic:1" }]

[grants]
net      = { hosts = ["api.meethue.com"], ports = [443], schemes = ["https"] }
secrets  = ["hue.bridge_token"]        # broker-side reference, never bytes
emit     = ["light.*@1", "power.switch@1"]
consume  = ["power.switch.request@1"]
clock    = true
random   = false

[limits]
memory_mb       = 16
fuel_ms         = 50
instances       = 4
bytes_out_day   = { "light.*@1" = 0 }  # data-use budget per Schema class

[interlock]
required = false
```

**The object the client renders:**

```json
{
  "schema": "totem.capability.diff@1",
  "adapter": "org.example.hue",
  "from": { "version": "2.3.1", "digest": "blake3:11aa…", "fingerprint": "blake3:0d31…" },
  "to":   { "version": "2.4.0", "digest": "blake3:6b1e…", "fingerprint": "blake3:7f90…" },
  "classification": "widening",
  "added":    [{ "kind": "net.host", "value": "api.meethue.com:443" }],
  "removed":  [{ "kind": "net.scheme", "value": "http" }],
  "widened":  [{ "kind": "data.use", "schema": "light.dimmable@1", "from_bytes_day": 0, "to_bytes_day": 4096 }],
  "narrowed": [],
  "evidence": { "wit_hash": "blake3:…", "egress_trace": "blake3:…", "gates": ["provenance:pass", "static:pass", "conformance:pass"] },
  "requires": "owner_approval",
  "render": [
    { "label": "New internet destination", "value": "api.meethue.com:443" },
    { "label": "Starts sending light state to the vendor cloud", "value": "up to 4 KiB/day" }
  ]
}
```

**Client decision — a pure function, not a prompt heuristic:**

```text
decide(installed, candidate, policy):
  verify TUF chain + threshold + snapshot/timestamp + auth time   else Block
  verify Sigstore bundle + Rekor inclusion                        else Block
  verify targets[adapter@ver].digest == served bytes              else Block
  verify candidate.lineage ∈ installed.continuity                 else RequireApproval("lineage_break")
  verify candidate.tier >= installed.tier                         else RequireApproval("tier_drop")
  d = fingerprint_diff(installed, candidate)
  if d.is_widening  -> RequireApproval(render(d))     # any Grant, host, port, scheme, secret, radio,
                                                      # child template, limit raise, data-use rise,
                                                      # new emitted Schema
  else              -> AutoUpdate                     # equal or strict narrowing
```

Rules that keep it honest:

- **Silent only for "nothing widened".** Narrowing is logged as an Event and never prompts.
- **Auto-update still needs fresh metadata and passing gates** (Gates 1–4 and 6; Gate 5 is advisory and can only raise severity). No gate is skipped because a publisher is trusted.
- **The prompt is host-rendered from typed fields (SI-27):** no publisher string, release-note HTML or Markdown. `render[].label` values come from a host-side table keyed by `kind`, never from the publisher (*reviewer clarification*).
- **Rate limit protects the human path:** 4 versions per 30 days per lineage by default.
- **Tier 2 equivalents:** a native-sidecar Adapter adds a binary diff (linked libraries, requested syscalls, network-namespace policy) to the same object.

### 3.6 Privacy-preserving signed Discovery Catalog

**Insight:** matcher data is *vendor-published data*, not user data. HA already has the matcher keys in every manifest but compiles them at build time from Core components only. Totem publishes the same kind of data as a TUF-signed target and evaluates it locally.

```json
{
  "schema": "totem.discovery.catalog@1",
  "version": 20261201,
  "issued": "2026-12-01T00:00:00Z",
  "expires": "2026-12-08T00:00:00Z",
  "limits": { "max_entries": 20000, "max_match_ms": 5, "no_regex": true },
  "entries": [
    {
      "adapter": "org.example.hue",
      "tier": "verified",
      "label": "Philips Hue bridge",
      "match": [
        { "kind": "mdns", "service": "_hue._tcp.local.", "txt": { "bridgeid": "prefix:*" } },
        { "kind": "ssdp", "st": "urn:schemas-upnp-org:device:basic:1", "server_prefix": "IpBridge" }
      ],
      "proof": { "kind": "link_button" },
      "rank": 100
    },
    {
      "adapter": "org.example.tasmota",
      "tier": "verified",
      "label": "Tasmota device",
      "match": [
        { "kind": "dhcp", "hostname_glob": "tasmota-*" },
        { "kind": "mdns", "service": "_http._tcp.local.", "txt": { "app": "tasmota" } }
      ],
      "proof": { "kind": "http_banner" },
      "rank": 40
    }
  ]
}
```

**RV-7:** the worker's second example entry carried `"tier": "published"`. [security-model.md](./security-model.md) §7.4 gives Published Adapters **no matchers** and requires Verified for generic matchers, so the example is corrected to `verified`; a catalog builder must reject any entry below Verified.

| Constraint | Why |
|---|---|
| Fixed matcher kinds only (`mdns`, `ssdp`, `dhcp`, `usb`, `ble`), typed fields | No code, no regex, no unbounded glob — avoids ReDoS and index blow-up |
| Exact service types / ST values; TXT and hostname allow one literal prefix + one `*` suffix | Bounded matching, bounded index |
| USB by `vid:pid` + optional description prefix; BLE by 16-bit company id or service UUID; DHCP by OUI prefix | Mirrors what transports expose ([24-discovery.md](../topics/24-discovery.md)) |
| Several Adapters may match one fingerprint; UI shows all, ranked by tier | Generic matchers are real (CP2102 `10C4:EA60`); pretending uniqueness invites squatting |
| Matchers require Verified tier | A never-run Adapter must not own an install prompt |
| Hard entry cap and match-time cap | A hostile catalog cannot stall the discovery Adapter |

**Runtime flow (all local):**

1. Transport Adapters (`mdns`, `ssdp`, `dhcp`, `usb`, `ble`) emit `discovery.candidate@1` with `transport`, `observer`, `scope`, `fingerprint`, `first_seen`, `expires_at`, `locator`, `hints`, `confidence`.
2. The discovery Adapter matches in memory and emits `discovery.candidate.matched@1` (candidate Adapter ids + rank). Both are **ephemeral** Schemas: never stored, never routed to an LLM or egress-capable Adapter (SI-12, SI-6).
3. The client shows "Found a bridge — install this Adapter?" with a **capability preview** rendered from the signed manifest: Grants, egress hosts, tier, publisher lineage, closure fingerprint, "dynamically tested: yes".
4. One approval installs the artifact into the sandbox; the claim becomes `discovery.claim.request@1`.
5. **Zero telemetry:** no candidate, fingerprint or "found" Event reaches the registry (SI-16).

**Anti-spoofing.** An mDNS/SSDP advertisement is unauthenticated text; a compromised LAN host can impersonate a bridge. A *branded* prompt therefore requires a fresh device-side proof bound to the manifest claim — Matter's device attestation with a fresh nonce is the model [S82]. Without proof the user sees a generic candidate list.

**Size.** 10,000 Adapters × ~120 B of matcher data ≈ 1.2 MB raw; CBOR + zstd ≈ 150–300 KB, ≈ 400–500 KB with labels (*estimate*, to be measured). HA's 5.1 MB index is not a like-for-like comparison: it also carries descriptions, stars and release metadata. Totem keeps those in a separate, optional display catalog fetched on demand.

**Freshness.** Catalog daily; revocation delta every 6–24 h; a catalog ships with each Totem release for air-gapped installs. Freshness gates *new installs and first activation*, never local function (SI-17).

### 3.7 Hot swap without a core restart, and instant rollback

The core never loads Adapter code; it routes Events. "Reload an Adapter" is a supervisor operation.

| Step | Tier 1 (WASM) | Tier 2 (process) |
|---|---|---|
| Prepare | Instantiate a new `Store` with the new component; nothing granted beyond the declaration | Start the new worker in its own namespace; do not claim hardware yet |
| Handoff | Supervisor revokes the old grant epoch, grants the new; no socket conflict because egress/LAN is host-brokered | Socket activation passes the listening fd; the radio lease moves atomically |
| Shadow (optional) | Run both, compare emitted Event sequences on recorded input | Same, with writes stubbed |
| Commit | Version pointer written to `CommitStore` | Same |
| Health window | Schema-validation failures, error rate, egress destination not in trace, watchdog | Same |
| Rollback | Previous store still warm; pointer flips back; in-flight requests fail closed with `request.rejected` | Same; old worker still running |

Eliminated from HA's model: **dependency conflict** (each artifact vendors and hashes its dependencies; Gate 3 treats a lockfile-only change that resolves a new source as code), the **restart tax**, and **"restore a whole backup"** (rollback is per Adapter and automatic on deviation). The `CommitStore` holds only `{version floor, revocation-set hash, installed digests, version pointers}` — trust state, not home data ([security-model.md](./security-model.md) §7.8).

### 3.8 What Totem must copy to be credible

| HA behaviour worth matching | Totem shape |
|---|---|
| Install → setup, no restart | Same, by construction |
| Update notice beside system updates, with notes | Generated client view over `adapter.version.published@1`; notes from signed metadata |
| Choose an older version from a menu | Version list from signed `targets`; no mutable-tag guesswork |
| Custom repo from a link | `totem adapter add <url>` → same gates in local mode, marked Unverified |
| Download source / mirror selection | TUF mirrors are interchangeable by design |
| First-run trust notice, admin-only, versioned acceptance | Same, plus a capability summary per install |
| HACS migration on first start | `adapter-hacs-import`: read the hub's installed-repository list, map each repo → candidate Adapter, synthesise `adapter.toml` from `manifest.json` (including its matcher keys), run the Python integration under Tier 2 `adapter-ha-host` |

**Strongest practical wedge:** Marketplace integrations already declare `zeroconf`/`ssdp`/`usb` matchers that Core does not use. Totem can honour them locally on day one of a migration. Reading matchers needs the manifest only, not code execution.

### 3.9 Where Totem's story is weak, and open questions

1. **Catalogue and ecosystem:** 6,158 repos vs zero; `adapter-ha-host` is a bridge with a maintenance treadmill (250–450 MB RSS per worker, *reviewer estimate* in [architecture.md](./architecture.md) §7.1).
2. **Radios cannot live in WASI:** Tier 2 host-brokered hardware is required; "sandboxed" is a per-tier claim.
3. **Approval fatigue:** rate caps, auto-narrowing and batching are design, not evidence.
4. **Key custody for small publishers:** Sigstore keyless via OIDC; self-hosted registries need a documented local mode (pinned publisher keys + local revocation file).
5. **Revocation still needs a channel:** a hub offline for a year learns nothing; a k-anonymous fleet signal is in tension with SI-16 and is *not* assumed.
6. **"No human review" is a claim until measured** against listing-readiness criteria L1–L5 ([security-model.md](./security-model.md) §7.6); until then say "sandbox + provenance + observed destinations + revocation".

Open questions: (1) does the discovery catalog ship in the OS image, via the registry, or both? (2) silent unchanged-capability updates by default, or "notify" for a lineage's first 90 days? (3) measure the real matcher catalog size at 10k Adapters before publishing a figure; (4) is a display-metadata catalog needed in v1, or is name + icon + link enough?

---

## 4. Clean-room Apple HAP-IP R2 wire reference and dual HomeKit Adapters

**Clean-room statement.** No code from HAP-NodeJS, Homebridge, hap-rs, aiohomekit, HAP-python, Apple's ADK [S87] or Home Assistant is reproduced. Constants, byte IDs and formulas are protocol facts restated from the public sources in §8. Unless tagged *inferred*, *unverified* or *estimate*, a row is verified in the source cited beside it.

**Licence caveat (R-4).** The HAP Non-Commercial R2 text is Apple-proprietary, licensed for personal non-commercial informational use, and is no longer distributed by Apple [S84][S85][S113]. Totem is a public research repo; any product path goes through MFi or Matter [S86]. This section restates protocol behaviour; it reproduces no specification text. Table numbers such as "5-7" come from an older edition quoted in [S100]; R2 numbering differs (RV-15).

**HAP-IP in one paragraph.** HTTP/1.1-shaped request/response over TCP on an accessory-chosen port, advertised over DNS-SD as `_hap._tcp`; a six-message SRP-6a **Pair-Setup**; a four-message X25519/Ed25519 **Pair-Verify** on every connection; then a ChaCha20-Poly1305 record layer over every HTTP message and every unsolicited `EVENT/1.0` push. The accessory exposes a JSON attribute database of accessories (`aid`), services and characteristics (`iid`, `type`, `perms`, `format`, value). No cloud component; discovery is link-local mDNS only [S84][S98].

### 4.1 mDNS / DNS-SD: `_hap._tcp.local.`

| Item | Value | Notes |
|---|---|---|
| Service type | `_hap._tcp` | [S88] |
| Instance name | User-visible name, UTF-8, ≤ 63 bytes | Must match `Name` in `AccessoryInformation` on `aid=1` [S100]; a short stable suffix reduces collisions (*inferred*) |
| Host name | `<sanitised-name>-<suffix>.local.` | Convention, not normative (*inferred*) |
| Port | The HAP TCP listener | Keep stable across reboots while paired (*inferred*) |
| TXT keys | `c#`, `ff`, `id`, `md`, `pv`, `s#`, `sf`, `ci`, `sh` | Exactly nine [S88]; `sh` only when a Setup ID exists; `ff` may be omitted when zero [S100] |

| Key | Type / range | Semantics | Rollover rule |
|---|---|---|---|
| `c#` | Decimal integer. Older text: `1..4294967295`; ADK stores `uint16` (`1..65535`) [S88][S100] | Configuration number. Bump when an accessory, service or characteristic is **added or removed**, and after firmware update. Persisted. | Use 16-bit monotonic, wrap to **1**, never 0 (*inferred* from the 32-bit-text vs 16-bit-implementation discrepancy) |
| `ff` | Decimal bitmask `0..255` | Pairing feature flags. Bit 0 (`0x01`) = Apple Authentication Coprocessor; bit 1 (`0x02`) = software authentication; bits 2–7 reserved [S92][S100] | Totem advertises `0` (no MFi claim) |
| `id` | `XX:XX:XX:XX:XX:XX`, uppercase hex | Device ID **and** accessory Pairing Identifier [S100] | Never rotate while paired |
| `md` | String, e.g. `Device1,1` | Model name | Static per firmware |
| `pv` | `<major>.<minor>` | Protocol version; HAP-IP R2 advertises `1.1`; absent ⇒ `1.0`; major mismatch ⇒ controller hides the accessory [S88][S99] | Changes only with protocol generation |
| `s#` | Must be `"1"` | State number, always 1 for IP [S88] | Never changes |
| `sf` | Decimal bitmask | Status flags (below) | Recompute and re-announce on every state change |
| `ci` | Decimal `1..65535` | Accessory Category Identifier (§4.1.2) | Never changes at runtime |
| `sh` | Base64, 8 chars ending `==` | Setup hash (§4.1.3) | Optional without a Setup ID |

#### 4.1.1 `sf` status flags

| Mask | Meaning |
|---|---|
| `0x01` | **Not paired** with any controller ⇒ discoverable/pairable |
| `0x02` | Not configured to join a Wi-Fi network (keep 0 on wired bridges) |
| `0x04` | A problem has been detected |
| `0x08`–`0x80` | Reserved, must be 0 |

[S100][S99]. **Clearing bit 0 after a successful Pair-Setup is the most common bridging interop bug.**

#### 4.1.2 `ci` category identifiers (1–36) [S97][S99][S110]

| ID | Category | ID | Category | ID | Category |
|---|---|---|---|---|---|
| 1 | Other | 13 | Window | 25 | HomePod |
| 2 | **Bridge** | 14 | Window Covering | 26 | Speaker |
| 3 | Fan | 15 | Programmable Switch | 27 | AirPort |
| 4 | Garage Door Opener | 16 | Range Extender | 28 | Sprinkler |
| 5 | Lightbulb | 17 | IP Camera | 29 | Faucet |
| 6 | Door Lock | 18 | Video Doorbell | 30 | Shower Head |
| 7 | Outlet | 19 | Air Purifier | 31 | Television |
| 8 | Switch | 20 | Air Heater | 32 | Target Controller (remote) |
| 9 | Thermostat | 21 | Air Conditioner | 33 | Router |
| 10 | Sensor | 22 | Air Humidifier | 34 | Audio Receiver |
| 11 | Security System | 23 | Air Dehumidifier | 35 | TV Set-Top Box |
| 12 | Door | 24 | Apple TV | 36 | TV Streaming Stick |

The category is a UI hint; controllers are not observed to validate it against exposed services [S101] (*inferred* in general). A Totem bridge uses `ci=2`.

#### 4.1.3 Setup hash `sh`

```text
material = SetupID (4 ASCII chars, [0-9A-Z]) ‖ DeviceID (17 ASCII chars, uppercase "AA:BB:…")
sh       = Base64( SHA-512(material)[0..4] )     // 4 bytes → 8 chars ending "=="
```

[S91][S102]. Gotchas: (1) **case** — hash the uppercase Device ID; a tolerant verifier accepts either casing (*inferred*); (2) `sh` is a 32-bit **correlation token, not a credential**. Reviewer-computed vector with placeholder inputs: SetupID `7OSX`, DeviceID `AA:BB:CC:DD:EE:FF` → `XIonQA==`.

#### 4.1.4 `X-HM://` setup payload

`"X-HM://"` + 9 base-36 characters + 4-character SetupID = 20 characters (fits QR alphanumeric mode) [S101][S102]. The nine characters encode one big-endian integer, zero-padded, alphabet `0-9A-Z`:

| Bits (MSB→LSB) | Field | Value |
|---|---|---|
| 45–43 | Version | 0 (the Home app rejects non-zero [S101]) |
| 42–39 | Reserved | 0 |
| 38–31 | Accessory category (8 bits) | e.g. 5 lightbulb, 2 bridge |
| 30 | Unassigned (WAC) | 0 |
| 29 | BLE supported | 0 for IP-only |
| 28 | IP supported | 1 |
| 27 | Paired (programmable NFC only) | 0 |
| 26–0 | Setup code as a decimal integer, hyphens removed | e.g. `10148005` |

Layout verified in [S91], corroborated by [S101][S102]. **Worked vector (recomputed in review):** category 5, IP flag, code `101-48-005` → `(5<<31) | (1<<28) | 10148005 = 11016001701` → `00526N5B9`; category 2 with the same code → `0023MZ2CL`.

**Setup code grammar.** `XXX-XX-XXX`, digits only. The ADK rejects degenerate codes (all digits equal, plain ascending/descending runs) [S91]. Generate with a CSPRNG and apply the rejections.

### 4.2 TLV8 wire format

- Item = `Type (1 byte) | Length (1 byte, 0..255) | Value`. Items are concatenated: no padding, count or terminator.
- Values > 255 bytes are split into **consecutive items of the same Type**; the receiver concatenates adjacent same-Type items. This is how 384-byte SRP public keys travel [S89][S98].
- `0xFF` with length 0 is a **separator** between repeated list entries (List Pairings), not between fields of one record [S89].
- Integers are little-endian, minimally encoded; `State`, `Method`, `Error`, `Permissions` are one byte; `Flags` (`0x13`) is 32-bit LE [S89].
- **Legacy fragmentation:** `0x0C` (`FragmentData`) and `0x0D` (`FragmentLast`) are obsolete since R7 [S89]. Totem's decoder refuses them explicitly; its encoder uses same-Type concatenation only.

| Type | Name | Payload | Notes |
|---|---|---|---|
| `0x00` | Method | 1 byte | 0 Pair-Setup, 1 Pair-Setup with Auth (MFi), 2 Pair-Verify, 3 Add Pairing, 4 Remove Pairing, 5 List Pairings, 6 Pair Resume (later releases) |
| `0x01` | Identifier | UTF-8 | Pairing identifier; controllers use 36-char uppercase UUIDs |
| `0x02` | Salt | ≥16 bytes | HAP uses 16 |
| `0x03` | PublicKey | bytes | SRP `A`/`B`, X25519 ephemeral key, or Ed25519 long-term key |
| `0x04` | Proof | 64 bytes | SRP `M1` or `M2` |
| `0x05` | EncryptedData | bytes | Ciphertext ‖ 16-byte tag |
| `0x06` | State | 1 byte | 1 = M1 … 6 = M6 |
| `0x07` | Error | 1 byte | Present only when non-zero |
| `0x08` | RetryDelay | seconds | Obsolete since R3 |
| `0x09` | Certificate | bytes | X.509 (MFi) |
| `0x0A` | Signature | 64 bytes | Ed25519 |
| `0x0B` | Permissions | 1 byte | `0x00` regular, `0x01` admin |
| `0x0C` / `0x0D` | FragmentData / FragmentLast | bytes | Obsolete |
| `0x0E` | SessionID | bytes | Pair Resume |
| `0x13` | Flags | uint32 LE | Transient `1<<4`, Split `1<<24` |
| `0xFF` | Separator | empty | List separator |

| Error | Name | Meaning |
|---|---|---|
| `0x01` | Unknown | Generic/unexpected |
| `0x02` | Authentication | Setup code or signature verification failed |
| `0x03` | Backoff | Obsolete since R3 |
| `0x04` | MaxPeers | Pairing table full |
| `0x05` | MaxTries | Attempt limit reached |
| `0x06` | Unavailable | Method unavailable (already paired, wrong method) |
| `0x07` | Busy | Another pairing session in progress |

All from [S89], corroborated by [S98][S104].

**Parser requirements for `totem-hap-wire::tlv8` (*inferred*, engineering):** total message ≤ 4 KiB; flat; reject truncated items and length overruns; cap same-Type concatenation per type (e.g. 1024 bytes); preserve ordering for List Pairings.

### 4.3 Pair-Setup — `POST /pair-setup`

| Rule | Value |
|---|---|
| Content type (both ways) | `application/pairing+tlv8` |
| Protocol failure | `200 OK` with TLV `Error`; `400` for malformed TLV in some implementations [S98][S104] |
| Concurrency | **One** Pair-Setup session at a time; a second ⇒ `Busy` [S90] |
| Already paired | ⇒ `Unavailable` [S90] |
| Attempt limit | **100** failed authentications, persisted; then `MaxTries` (re-verified in review) [S90] |
| On success | Persist pairing, clear `sf` bit 0, re-announce TXT |

#### 4.3.1 SRP-6a profile

| Parameter | Value |
|---|---|
| Group | RFC 5054 **3072-bit** group, 384 bytes, `g = 5` [S95] |
| `N` | `2^3072 − 2^3008 − 1 + 2^64·([2^2942·π] + 1690314)`; hex begins `FFFFFFFF FFFFFFFF C90FDAA2 …` [S95] |
| Hash `H` | SHA-512 |
| Username `I` | ASCII `Pair-Setup` — **10 bytes** (a worker report said 9; RV-10) [S90] |
| Password `P` | Setup code **with hyphens**, `XXX-XX-XXX`, 10 ASCII bytes [S104][S91] |
| Salt `s` | 16 random bytes per session |
| Ephemerals `a`, `b` | ≥ 32 random bytes [S95] |
| `PAD(x)` | Big-endian, left-zero-padded to 384 bytes [S95] |

```text
x  = H( s ‖ H( I ‖ ":" ‖ P ) )
v  = g^x mod N                      # accessory's verifier
k  = H( N ‖ PAD(g) )
A  = g^a mod N                      # controller
B  = (k·v + g^b) mod N              # accessory
u  = H( PAD(A) ‖ PAD(B) )
S_controller = (B − k·g^x)^(a + u·x) mod N
S_accessory  = (A · v^u)^b          mod N
K  = H(S)                           # 64-byte session key
M1 = H( (H(N) ⊕ H(g)) ‖ H(I) ‖ s ‖ PAD(A) ‖ PAD(B) ‖ K )     # controller proof
M2 = H( PAD(A) ‖ M1 ‖ K )                                    # accessory proof
```

Notes:

- `A` and `B` are fixed-width 384-byte inputs to the proof in Apple's ADK (re-verified in review) [S90]; `H(g)` is over the minimal one-byte `g` (*inferred* from the same source). Whether `S` is hashed padded or minimal when it has leading zero bytes is *unverified* — cover it with a recorded-trace vector (§4.10).
- **On the wire** the ADK emits `B` with leading zero bytes stripped and left-pads an incoming `A`; a receiver must accept 1..384-byte public keys and pad [S90]. Emitting 384 padded bytes is also accepted by known controllers (*inferred*).
- **Interop killer #3.** A "simplified" proof (`M1 = H(A ‖ B ‖ S)`), as some general-purpose SRP crates implement, is rejected by Apple controllers; HAP needs the `H(N) ⊕ H(g)` construction above [S109] (*inferred* for the general claim). Do not adopt a generic SRP client wholesale.

#### 4.3.2 Messages M1–M6

| Msg | Direction | TLV contents |
|---|---|---|
| **M1** | controller → accessory | `State=1`, `Method=0` (1 = with Auth, MFi only) |
| **M2** | accessory → controller | `State=2`, `Salt` (16 B), `PublicKey=B`; on failure `State=2` + `Error` |
| **M3** | controller → accessory | `State=3`, `PublicKey=A`, `Proof=M1` (64 B) |
| **M4** | accessory → controller | `State=4`, `Proof=M2` (64 B); bad proof ⇒ `Error=0x02` and the persisted attempt counter increments [S90] |
| **M5** | controller → accessory | `State=5`, `EncryptedData` = AEAD(key = setup AEAD key, nonce `PS-Msg05`, no AAD) over sub-TLV `{Identifier = iOSDevicePairingID, PublicKey = iOSDeviceLTPK (32 B), Signature = Ed25519(iOSDeviceLTSK, iOSDeviceX ‖ iOSDevicePairingID ‖ iOSDeviceLTPK)}` |
| **M6** | accessory → controller | `State=6`, `EncryptedData` (nonce `PS-Msg06`) over `{Identifier = AccessoryPairingID, PublicKey = AccessoryLTPK, Signature = Ed25519(AccessoryLTSK, AccessoryX ‖ AccessoryPairingID ‖ AccessoryLTPK)}` |

Shapes from [S98][S104]; signature material from [S90].

#### 4.3.3 HKDF-SHA-512 strings (RFC 5869, `ikm = K`, 32-byte output) [S90][S159]

| Purpose | Salt (ASCII) | Info (ASCII) |
|---|---|---|
| M5/M6 AEAD key | `Pair-Setup-Encrypt-Salt` | `Pair-Setup-Encrypt-Info` |
| `iOSDeviceX` | `Pair-Setup-Controller-Sign-Salt` | `Pair-Setup-Controller-Sign-Info` |
| `AccessoryX` | `Pair-Setup-Accessory-Sign-Salt` | `Pair-Setup-Accessory-Sign-Info` |
| MFi M4 blob (hardware auth only) | `Pair-Setup-Encrypt-Salt` | `Pair-Setup-Encrypt-Info`, nonce `PS-Msg04` |

**Nonce:** 12 bytes = four zero bytes ‖ the 8 ASCII label bytes (`PS-Msg05`, `PS-Msg06`). **AAD:** empty [S90][S104].

#### 4.3.4 Bookkeeping, failures and post-success obligations

- In memory only per session: `b`, `B`, `s`, `K`, `M1`/`M2`, the AEAD key. `v` may be precomputed when the setup code is installed.
- `AccessoryPairingID` = Device ID (`id` TXT value) [S100]. `AccessoryLTSK`/`LTPK` are generated once; rotating them invalidates every pairing.
- Persist `{iOSDevicePairingID, iOSDeviceLTPK, permissions = admin}` **before** sending M6 (*inferred*: a crash after M6 without persistence strands the controller).

| Condition | Response |
|---|---|
| Wrong `Method` | `Error = 0x06` |
| Malformed TLV / missing field | `Error = 0x01` (some implementations: HTTP 400) |
| Bad SRP proof at M3 | M4 + `Error = 0x02`; counter++ |
| Bad signature/decrypt at M5 | M6 + `Error = 0x02`; counter++ |
| 100 failures | M2 + `Error = 0x05` until factory reset |
| Pairing table full | `Error = 0x04` |
| Second concurrent session | `Error = 0x07` |

After success: (1) persist the pairing; (2) clear `sf` bit 0 and re-announce; (3) leave `id`, `c#`, `s#`, `ci` unchanged; (4) never reveal the setup code in logs, TXT or `AccessoryInformation`.

### 4.4 Pair-Verify — `POST /pair-verify`

Runs on every new TCP connection before any other request; proves possession of the long-term keys and derives fresh session keys (forward secrecy) [S84].

| Msg | Direction | TLV contents |
|---|---|---|
| **M1** | controller → accessory | `State=1`, `PublicKey = iOSDeviceCurve25519PK` (32 B) |
| **M2** | accessory → controller | `State=2`, `PublicKey = AccessoryCurve25519PK`, `EncryptedData` (nonce `PV-Msg02`) over `{Identifier = AccessoryPairingID, Signature = Ed25519(AccessoryLTSK, AccessoryCurve25519PK ‖ AccessoryPairingID ‖ iOSDeviceCurve25519PK)}` |
| **M3** | controller → accessory | `State=3`, `EncryptedData` (nonce `PV-Msg03`) over `{Identifier = iOSDevicePairingID, Signature = Ed25519(iOSDeviceLTSK, iOSDeviceCurve25519PK ‖ iOSDevicePairingID ‖ AccessoryCurve25519PK)}` |
| **M4** | accessory → controller | `State=4` (success) or `State=4` + `Error=0x02` |

Signature order is always **own ephemeral key ‖ own identifier ‖ peer ephemeral key** [S98][S104]. `shared = X25519(own secret, peer public)`, 32 raw bytes, used directly as HKDF input [S161].

| Purpose | Salt | Info |
|---|---|---|
| Pair-Verify AEAD key | `Pair-Verify-Encrypt-Salt` | `Pair-Verify-Encrypt-Info` |
| **Accessory → Controller** session key | `Control-Salt` | `Control-Read-Encryption-Key` |
| **Controller → Accessory** session key | `Control-Salt` | `Control-Write-Encryption-Key` |

**Interop killer #2 — key direction (RV-11).** "Read" and "Write" are named from the **controller's** side: the controller *reads* (decrypts) accessory→controller traffic with the `Read` key and *writes* (encrypts) controller→accessory traffic with the `Write` key. Two independent sources agree [S98][S103], and one public Rust API encodes the same convention [S109].

| Role | Encrypts with | Decrypts with |
|---|---|---|
| `adapter-homekit-bridge` (accessory role) | `Control-Read-Encryption-Key` | `Control-Write-Encryption-Key` |
| `adapter-homekit-controller` (controller role) | `Control-Write-Encryption-Key` | `Control-Read-Encryption-Key` |

Swapping them yields a session that verifies and then delivers garbage.

Failure and persistence: unknown identifier or bad signature at M3 ⇒ `Error=0x02` and close, with a uniform error that does not reveal which check failed (*inferred*); decrypt failure ⇒ `Error=0x02`, no partial state. On success derive both keys, reset both counters to 0, send **M4 in plaintext** (the last plaintext message), then switch the socket to the record layer [S98][S103].

### 4.5 Encrypted session framing

```text
+-------------------+------------------------+------------------+
| 2-byte LE length  | ciphertext             | 16-byte tag      |
| (plaintext, AAD)  | 1..1024 bytes          | Poly1305         |
+-------------------+------------------------+------------------+
nonce (12 bytes) = 00 00 00 00 ‖ u64_le(counter)
```

- `length` is the plaintext byte count, sent in the clear and supplied as **AAD** [S104][S103].
- ChaCha20-Poly1305 (RFC 8439) over at most **1024** plaintext bytes per frame; longer HTTP messages are split and reassembled [S96][S103].
- Independent counters per direction, both starting at 0 when encryption begins, +1 per frame; both reset on every new connection [S103].
- **Failure:** a tag failure or `length > 1024` ⇒ tear down the TCP connection immediately, no error message, no resynchronisation (*inferred*; universally implemented). Counter overflow ⇒ teardown.

| HTTP rule | Detail |
|---|---|
| Version | HTTP/1.1; `Host` present but ignored (*inferred*) |
| Body framing | `Content-Length`; no chunked requests in practice (*inferred*) |
| Keep-alive | Long-lived connections are the norm |
| Pipelining | Responses ordered; `EVENT/1.0` messages interleave, so the reader demuxes by start line (`HTTP/1.1` vs `EVENT/1.0`) [S109] |
| Idle timeout | Accessory may close idle connections; keep at least a few minutes (*inferred*). A 5 s handshake-stage deadline is a practitioner choice (*unverified*) |
| Concurrency | Several simultaneous verified sessions are required in multi-controller homes; **8 is a safe engineering floor, 16 comfortable** (*inferred*; no normative figure found — *unverified*) |
| Size caps | Header ≤ 8 KiB, body ≤ 16 KiB for control traffic (*inferred*, Totem bound) |

### 4.6 HTTP endpoints, status codes and `EVENT/1.0`

Every endpoint except `/pair-setup` and `/pair-verify` needs a verified session; otherwise **`470 Connection Authorization Required`** (HAP-specific), empty or with `{"status":-70411}` [S94].

#### 4.6.1 `GET /accessories`

`application/hap+json`. Clean-room example (corrected in review — the worker's example attached the wrong type IDs, RV-12):

```json
{
  "accessories": [
    {
      "aid": 1,
      "services": [
        {
          "iid": 1,
          "type": "3E",
          "characteristics": [
            { "iid": 2, "type": "14", "perms": ["pw"], "format": "bool" },
            { "iid": 3, "type": "20", "perms": ["pr"], "format": "string", "value": "Totem" },
            { "iid": 4, "type": "21", "perms": ["pr"], "format": "string", "value": "Totem Bridge" },
            { "iid": 5, "type": "23", "perms": ["pr"], "format": "string", "value": "Totem Bridge" },
            { "iid": 6, "type": "30", "perms": ["pr"], "format": "string", "value": "TOTEM-0001" },
            { "iid": 7, "type": "52", "perms": ["pr"], "format": "string", "value": "1.0.0" }
          ]
        },
        {
          "iid": 8,
          "type": "A2",
          "characteristics": [
            { "iid": 9, "type": "37", "perms": ["pr"], "format": "string", "value": "1.1.0" }
          ]
        }
      ]
    }
  ]
}
```

| Element | Rule |
|---|---|
| `aid` | Stable for the pairing lifetime; `1` is the bridge itself. Totem allocates within `1..2^32−1` (engineering choice; the specification's upper bound is *unverified* in this pass, RV-16) |
| `iid` | Unique **within** one accessory, stable. The `AccessoryInformation` service conventionally takes `iid = 1` (*unverified* as a hard requirement) |
| `type` | Short form (`"3E"`) or full UUID (`0000003E-0000-1000-8000-0026BB765291`); accept both [S84] |
| `perms` | `pr` paired read, `pw` paired write, `ev` events, `aa` additional authorization, `tw` timed write, `hd` hidden [S97] |
| `format` | `bool`, `int`, `float`, `string`, `uint8`, `uint16`, `uint32`, `uint64`, `tlv8`, `data` (the worker listed a subset; the wider integer formats are *unverified* in this pass) |
| Metadata | `unit`, `minValue`, `maxValue`, `minStep`, `validValues`, `validValuesRange`, `maxLen`, `description`, `ev` |
| Size | One HTTP response; stream-build if it approaches ~256 KiB (*inferred*) |

`AccessoryInformation` (`0x3E`): `Identify 0x14` (`pw`), `Manufacturer 0x20`, `Model 0x21`, `Name 0x23`, `SerialNumber 0x30`, `FirmwareRevision 0x52`. `HAPProtocolInformation` (`0xA2`): `Version 0x37` = `"1.1.0"` [S93].

#### 4.6.2 `GET /characteristics`

`GET /characteristics?id=1.9,1.10,2.14&meta=1&perms=1&type=1&ev=1` — `id` is a required comma-separated list of `aid.iid`; `meta`, `perms`, `type`, `ev` are optional booleans [S98].

- All succeed ⇒ `200 OK`, no `status` fields.
- **Any** failure ⇒ **`207 Multi-Status`** with a `status` on **every** entry, `0` for successes [S98]. Unknown `aid`/`iid` ⇒ `-70409`.

#### 4.6.3 `PUT /characteristics`

```json
{"characteristics":[
  {"aid":1,"iid":9,"value":true},
  {"aid":2,"iid":4,"value":1,"pid":123456,"r":true}
]}
```

| Field | Meaning |
|---|---|
| `aid`, `iid` | Required |
| `value` | The write; may be omitted when only `ev` is toggled |
| `ev` | Subscribe/unsubscribe to events on this connection |
| `r` | Request a write response: the 207 body carries the (possibly coerced) `value` |
| `pid` | Timed-write id from `PUT /prepare` |

| Condition | Status |
|---|---|
| Every write succeeded, no `r` | `204 No Content` |
| Any failure, **or** any `r:true` | `207 Multi-Status`, each entry with `status` (and `value` if `r`) |
| Malformed JSON | `400` + `{"status":-70410}` |
| Not authenticated | `470` + `{"status":-70411}` |

[S98]. A separate `ti` TTL field in R2 is *unverified*.

#### 4.6.4 `PUT /prepare` (timed writes)

`{"pid": 123456, "ttl": 10000}` — `ttl` in **milliseconds**, `1..2^31−1`; stored **per connection**; one outstanding `pid` (a new prepare replaces the old); response `200` + `{"status":0}`; invalid ⇒ `400` + `{"status":-70410}` [S98]. A characteristic with `tw` rejects a plain write with **`-70410`** [S94].

#### 4.6.5 HAP status codes

| Code | Meaning | In Apple ADK constant set? |
|---|---|---|
| `0` | Success | yes |
| `-70401` | Insufficient privileges | yes |
| `-70402` | Unable to perform operation / communicate with the service | yes |
| `-70403` | Resource busy | yes |
| `-70404` | Write to read-only characteristic | yes |
| `-70405` | Read from write-only characteristic | yes |
| `-70406` | Notification not supported | yes |
| `-70407` | Out of resources | yes |
| `-70408` | Operation timed out | **no** — present in implementation tables only [S98][S111] |
| `-70409` | Resource does not exist | yes |
| `-70410` | Invalid value in request (also: `tw` without prepare) | yes |
| `-70411` | Insufficient authorization | yes |
| `-70412` | Not allowed in current state | no — newer implementations only [S98] |

ADK column re-verified in review [S94] (RV-14).

#### 4.6.6 `POST /pairings`

Verified **admin** session; TLV8 body; `State=1`, `Method ∈ {3,4,5}` [S89].

| Method | Request | Response |
|---|---|---|
| **Add** `3` | `Identifier`, `PublicKey` (32 B), `Permissions` | `State=2` (or + `Error`); updates an existing identifier |
| **Remove** `4` | `Identifier` | `State=2`; removing a non-existent identifier still succeeds. **Removing the last admin deletes every pairing** and returns the accessory to unpaired (`sf` bit 0 set) |
| **List** `5` | — | `State=2`, then per pairing `Identifier`, `PublicKey`, `Permissions`, entries separated by `0xFF 0x00` |

```text
06 01 02                                              # State = 2
01 24 <36-byte UUID> 03 20 <32-byte LTPK> 0B 01 01    # admin
FF 00
01 24 <36-byte UUID> 03 20 <32-byte LTPK> 0B 01 00    # regular
```

Errors: `0x02` (non-admin), `0x04` MaxPeers, `0x07` Busy. In Totem, wiping pairings also revokes every Grant bound to them (*inferred* design).

#### 4.6.7 `POST /identify`

Only while **unpaired**; when paired ⇒ `400` (typically `{"status":-70401}`; exact code *inferred*). Success ⇒ `204` and a physical identify action. Also reachable as the `Identify` characteristic.

#### 4.6.8 `EVENT/1.0` unsolicited notifications

```text
EVENT/1.0 200 OK\r\n
Content-Type: application/hap+json\r\n
Content-Length: <n>\r\n
\r\n
{"characteristics":[{"aid":1,"iid":9,"value":true}]}
```

| Rule | Detail |
|---|---|
| Transport | Only on a verified, encrypted session |
| Subscription | `PUT /characteristics` with `ev:true`; **per connection**, dies with it |
| Originating connection | Never echo a change to the connection that wrote it; other subscribers get it (*inferred*; universally implemented) |
| Batching | Several `{aid,iid,value}` entries may share one body; one implementation batches on a **250 ms** timer with immediate flush for marked characteristics [S98] |
| Coalescing | That implementation drops a queued event only if the **last** queued one for the same `(aid,iid)` has an identical value [S98] |
| Ordering | Totem emits chronologically and keeps internal sequence numbers (*inferred* recommendation; one implementation reverses its queue, which Totem does not copy) |
| During a request | Defer events until the response is written [S98] |
| Back-pressure | Bound the per-connection queue (e.g. 64), coalesce latest per `(aid,iid)`, drop oldest (*inferred*) |

### 4.7 Bridge topology

| Requirement | Detail |
|---|---|
| `aid=1` | The bridge: `ci=2`; **only** `AccessoryInformation` (`0x3E`) and `HAPProtocolInformation` (`0xA2`); no functional services [S93] |
| Bridged accessories | `aid ≥ 2`, **persistent and immutable** for the pairing lifetime (HomeKit stores rooms and automations against `aid`) |
| Maximum | **150** accessory objects per bridge [S112]; older text says 100 [S114] (*inferred* that R2-era text is 150) |
| Restrictions | R2-era text says accessories that enable physical access (door locks) and IP/BLE-controllable accessories must not be bridged [S114]; community bridges expose locks in practice (*inferred*) — treat as a certification rule, not a runtime interop rule (*unverified*) |
| `c#` | Bump on any add/remove; controllers re-fetch `/accessories` [S100] |
| `aid` reuse | Never reuse; tombstone (*inferred*) |

**`ThingId → aid`.** The bridge Adapter persists `{ThingId → aid}`, `iid` allocations and `c#` in a `CommitStore` Adapter; allocation is monotonic from 2; a Path rename never changes `aid`; deleting a Thing tombstones its `aid`; an incompatible Schema change keeps the `aid`, allocates new `iid`s and bumps `c#` (*inferred* design).

**Beyond 150 Things — shard into child Adapters (Principle 2):**

```text
adapter-homekit-bridge (parent, supervisor)
├── bridge-shard-0   own id / port / setup code, ci=2, up to 150 Things
├── bridge-shard-1   own id / port / setup code, ci=2
└── bridge-shard-N
```

| Concern | Design (*inferred*) |
|---|---|
| Partitioning | By Path subtree (room/area) or stable hash of `ThingId`; **never rebalance automatically** — moving a Thing breaks its HomeKit identity |
| Identity | Each shard has its own Device ID, Ed25519 key, pairing table, Setup ID, `sh` |
| Supervision | Parent spawns, health-checks, restarts with backoff; shard Grants ⊆ parent Grants (SI-18) |
| UX cost | One "Add Accessory" flow per shard; an explicit owner decision |
| Threshold | One bridge to 150; warn near ~120 [S112] |

### 4.8 Dual Totem Adapters

**Placement (RULES.md ladder):** rung 2, "new Adapter". No new primitive, no Core ADR, and nothing in `totem-core` learns a HomeKit word.

| Artefact | Contents |
|---|---|
| `totem-hap-wire` (library, no Totem deps) | TLV8, SRP-6a, Pair-Setup/Verify state machines, record layer, HAP HTTP codec, JSON model, `EVENT/1.0` demux. Pure, `no_std + alloc` capable. A protocol codec, like an MQTT codec |
| `totem-hap-model` (library) | Tables: Totem Schema ⇄ HAP service/characteristic; value coercion; units |
| `adapter-homekit-bridge` | Accessory role: publishes Things as a HAP bridge |
| `adapter-homekit-controller` | Controller role: consumes third-party HAP accessories as Things |

**Tier.** v1 is a **Tier 2 confined process**: it needs a LAN TCP listener, mDNS registration and long-lived per-connection state, and `wasi:sockets` is never linked (SI-3). Later: a Tier 1 component plus a **host LAN broker** (host owns the listener and mDNS, the guest sees opaque connection handles and framed bytes; the host may also perform Pair-Setup/Verify so keys never enter the guest). Either way the Adapter requests `net.listen`, `net.connect`, `mdns.advertise`, `mdns.browse` as Grants (RULES.md rule 7); it is LAN-zone only (SI-4), which also satisfies the exfiltration-triangle rule for any direct-secret mode (SI-2, D-7).

**Principle 8 state audit:**

| State | Where it lives | Why |
|---|---|---|
| Ed25519 long-term key pair | `vault.sealed` (process-isolated, SI-1) | Compromise = impersonation |
| Pairing table `{pairingID, LTPK, permissions}` | `CommitStore` Adapter, encrypted at rest, keyed by Device ID | Must survive restart; secret-class |
| `ThingId ↔ aid`, `iid` allocations, `c#`, failed-attempt counter | `CommitStore` Adapter | Identity stability |
| Setup code / Setup ID / `X-HM://` payload | **`ephemeral` Schema**, memory only (SI-12) | One-time bootstrap secret; never stored, logged or shown to an LLM Adapter |
| Attribute database | **Derived** at start from the Thing set + `totem-hap-model` | No duplication |
| Characteristic values | Read from `retained` Schemas on the bus | Core stores nothing |
| Subscriptions, `pid` timers | Per connection, in Adapter memory | Die with the connection |

Removing the vault slot and the `CommitStore` entries returns the bridge to `sf=1`, factory-fresh.

**Schema ⇄ HAP mapping** (illustrative; service selection is driven by the Schemas a Thing speaks, never by a name):

| Totem Schema family (illustrative) | HAP service | Key characteristics |
|---|---|---|
| `power.switch@1` | Switch `0x49` | `On 0x25` (bool, pr/pw/ev) |
| `light.dimmable@1` | Lightbulb `0x43` | `On 0x25`, `Brightness 0x08` (int 0..100) |
| `light.color_temperature@1` | Lightbulb `0x43` | `ColorTemperature 0xCE` (mireds) |
| `light.color_hsb@1` | Lightbulb `0x43` | `Hue 0x13` (0..360), `Saturation 0x2F` (0..100), `Brightness` |
| `power.outlet@1` | Outlet `0x47` | `On 0x25`, `OutletInUse 0x26` |
| `fan.speed@1` | Fan v2 `0xB7` | `Active 0xB0`, `RotationSpeed 0x29` (legacy Fan `0x40` uses `On 0x25`) — RV-13 |
| `climate.setpoint@1` | Thermostat `0x4A` | `CurrentTemperature 0x11`, `TargetTemperature 0x35`, `CurrentHeatingCoolingState 0x0F`, `TargetHeatingCoolingState 0x33` |
| `lock.request@1` / `lock.state@1` | LockMechanism `0x45` | `LockCurrentState 0x1D`, `LockTargetState 0x1E` (**`tw` + `aa`**) |
| `door.motorised@1` | GarageDoorOpener `0x41` | `CurrentDoorState 0x0E`, `TargetDoorState 0x32` (**`tw` + `aa`**) |
| `cover.position@1` | WindowCovering `0x8C` | `CurrentPosition 0x6D`, `TargetPosition 0x7C`, `PositionState 0x72` |
| `temperature@1` | TemperatureSensor `0x8A` | `CurrentTemperature 0x11` |
| `humidity@1` | HumiditySensor `0x82` | `CurrentRelativeHumidity 0x10` |
| `contact@1` | ContactSensor `0x80` | `ContactSensorState 0x6A` |
| `motion@1` | MotionSensor `0x85` | `MotionDetected 0x22` |
| `security.mode@1` | SecuritySystem `0x7E` | `SecuritySystemCurrentState 0x66`, `SecuritySystemTargetState 0x67` (**`tw` + `aa`**) |
| `media.input@1` | Television `0xD8` | `Active 0xB0`, `ActiveIdentifier 0xE7` |
| `media.volume@1` | Speaker `0x113` | `Mute 0x11A`, `Volume 0x119` — RV-13 |

Service IDs `0x3E`, `0xA2`, `0x41`, `0x43`, `0x7E`, `0x80`, `0xB7`, `0x113` verified in [S93]; `0x40`, `0x45`, `0x47`, `0x49`, `0x8C`, `0xD8` in [S162]; the remaining service and characteristic IDs are standard values carried from the worker report and not individually re-checked (*unverified* in this pass).

| Totem Schema type | HAP `format` | Rule |
|---|---|---|
| bool | `bool` | — |
| int with min/max/step | `int` / `uint8` | Emit `minValue`/`maxValue`/`minStep`; clamp on write and return the clamped value on `r` |
| float with unit | `float` | Map to HAP `unit` (`celsius`, `percentage`, `arcdegrees`, `seconds`, `lux`) |
| enum | `uint8` | Emit `validValues`; unknown ⇒ `-70410` |
| string | `string` | Enforce `maxLen` |
| bytes | `data` (or `tlv8` only for HAP-defined structures) | — |
| duration | `float` seconds | Round to `minStep` |
| colour | three characteristics | No composite |
| `ephemeral` | — | Never exposed |

**Write path (bridge), using requests per RULES.md rule 3 (RV-15):**

```text
PUT /characteristics (aid, iid, value)
  → totem-hap-model: (aid, iid) → (ThingId, Schema, typed value)
  → Adapter emits a request Event (e.g. lock.request@1) with a mandatory deadline (SI-30),
    as the principal bound to this controller pairing
  → bus enforcement point: Grant, Owner Safety Policy (SI-8), session taint (SI-11),
    Thing actuation ledger (SI-23)
  → the owning Adapter actuates and emits the settlement + state Events
  → bridge sends EVENT/1.0 to every *other* subscribed connection
```

**Read path:** serve the Thing's last `retained` value. If the Thing is unreachable, do not fabricate: return `-70402` (*inferred*).

| | `adapter-homekit-bridge` | `adapter-homekit-controller` |
|---|---|---|
| Inputs | State Events; controller requests; pairing requests | mDNS browse results; HAP events; Flow requests |
| Outputs | `EVENT/1.0`, HAP responses, request Events | Observation Events, HAP writes, pairing operations |
| Identity | One Device ID + key per shard, in `vault.sealed` | Own pairing UUID + key; per-accessory `AccessoryPairingID` + `AccessoryLTPK` |
| Pairing | SRP server; persisted 100-attempt counter; single session; `MaxPeers` bound (e.g. 16, *inferred*) | SRP client; matches a scanned `X-HM://` payload by `sh` when present, else category [S109] |
| Things | Derived from the granted Thing set | One Thing per `aid`; identity `(pairingID, aid)`; Schemas derived from the service set |
| Actuation | §4.8 write path | `tw` characteristics go through `PUT /prepare`; `-70402` maps to an availability Event, not a hard failure (*inferred*) |
| Failure | Vault unavailable ⇒ refuse to advertise; never mint a new key silently | Bad signature ⇒ mark pairing broken, emit an Event; never retry under a new identity |
| Audit | Every pairing add/remove, admin change and `security`-class actuation, with the pairing ID as actor (SI-19) | Same for pairing and writes |

Both are input *and* output (Principle 4) and push/pull-agnostic (Principle 5): the controller may poll `GET /characteristics` or subscribe with `ev`; Flows cannot tell.

**Owner Safety Policy and Grants for `security`-class Things:**

| Layer | Rule |
|---|---|
| HAP | Locks, garage doors and security systems expose `perms: ["pr","pw","ev","tw","aa"]`; a bare write returns `-70410` [S94][S98] |
| Grant | Each controller pairing is a principal with Grants; observe-only ⇒ `-70401` on write; Grants attenuate monotonically (SI-18) |
| Owner Safety Policy | A `security`-class request may still require a host-rendered approval (SI-8, SI-27); the HAP write returns `-70403` while pending and the final state arrives as an event (*inferred* design) |
| Taint | A tainted agent session cannot perform a privileged action without fresh owner confirmation (SI-11); if a HomeKit controller is itself agent-driven, Totem cannot see that taint — treat every HomeKit pairing as an external principal with its own narrow Grants (*reviewer note*) |
| Rate | Per-Thing budgets from the actuation ledger (SI-23); excess ⇒ `-70403` |
| Audit | Request, approval, denial and state transition recorded with actor, Grant, taint and `pid` (SI-19) |

| Lifecycle scenario | Behaviour (*inferred*) |
|---|---|
| Vault unavailable at start | Refuse to advertise; emit a problem Event; set `sf` `0x04` if advertising at all |
| `CommitStore` lost, vault intact | Cannot honour pairings; advertise unpaired only after an explicit owner reset |
| Pairing table full | `MaxPeers`; client surfaces "remove an old controller" |
| Shard crash | Parent restarts with backoff; mDNS re-registered with the same `id`/`c#`; controllers re-verify |
| Clock | No wall clock needed; TTL timers use a monotonic clock |

### 4.9 Rust crate audit (crates.io, re-read in review on 2026-12-01 [S105])

| Crate | Latest | Licence | HAP notes |
|---|---|---|---|
| `chacha20poly1305` | 0.11.0 | Apache-2.0 OR MIT | IETF 96-bit nonce. Nonces are deterministic (`0000 0000 ‖ label` or `‖ u64le(counter)`); never let the crate generate them. AAD = 2-byte LE length (records) or empty (pairing) |
| `ed25519-dalek` | 3.0.0 | **BSD-3-Clause** | Pure Ed25519 (RFC 8032) [S160]; prefer strict verification; list in NOTICE |
| `x25519-dalek` | 3.0.0 | **BSD-3-Clause** | Raw 32-byte shared secret straight into HKDF; reject the all-zero result |
| `curve25519-dalek` | 5.1.0 | **BSD-3-Clause** | Transitive |
| `hkdf` | 0.13.0 | MIT OR Apache-2.0 | Salt and info are **ASCII bytes**, not hex |
| `sha2` | 0.11.3 (2026-11-30) | MIT OR Apache-2.0 | SHA-512 for SRP, HKDF, setup hash; pin exactly |
| `crypto-bigint` | 0.7.11 | Apache-2.0 OR MIT | Preferred for 3072-bit SRP; **verify** the chosen `modpow` path is constant-time for a secret exponent (*unverified*) |
| `num-bigint` | 0.5.1 (0.4.8 line also maintained) | MIT OR Apache-2.0 | Easiest, but variable-time `modpow`; not for a hardened build |
| `srp` | 0.6.0 (0.7.0-rc.3 pre) | MIT OR Apache-2.0 | **Not usable as-is**: simplified proof (§4.3.1) |
| `subtle` | 2.6.1 | BSD-3-Clause | Constant-time comparison of proofs |
| `mdns-sd` | 0.22.0 | Apache-2.0 OR MIT | Explicit instance/host/port/TXT; choose interfaces deliberately; name-conflict policy is yours |
| `httparse` | 1.10.1 | MIT OR Apache-2.0 | Will not parse an `EVENT/1.0` start line — demux first |
| `base64` | 0.23.1 | MIT OR Apache-2.0 | `sh` uses the standard alphabet with padding |
| `serde_json` | 1.0.154 | MIT OR Apache-2.0 | `aid`/`iid` are integers; bound nesting and size |
| `tokio` | 1.54.1 | MIT | Tier 2 process only; keep `totem-hap-wire` runtime-agnostic |
| `rand_core` | 0.10.1 | MIT OR Apache-2.0 | OS CSPRNG for salt, ephemerals, long-term key |

**Licence bottom line.** The RustCrypto stack is MIT/Apache; the dalek crates and `subtle` are **BSD-3-Clause** — permissive, Apache-compatible, attribution in `NOTICE` required. A strict MIT/Apache-only graph would force `ring`/`aws-lc-rs` (C/asm, worse for `no_std`) — not worth it (*inferred*).

| Existing HAP crate | Latest | Licence | Assessment |
|---|---|---|---|
| `hap` (hap-rs) [S106] | 0.0.10 stable, 0.1.0-pre.15 | MIT/Apache-2.0 | Accessory-side framework; last published 2022-08; no controller role. Wrong layer, dormant |
| `micro_hap` [S107] | not on crates.io | Apache-2.0 | `no_std`, BLE-only; its README says it follows Apple's reference implementation — wrong transport and a **clean-room hazard**; do not read for design |
| `hap-tlv8` / `hap-crypto` / `hap-pairing` / `hap-transport` / `hap-controller` [S108] | 1.0.0 / 1.4.0 / 2.1.0 / 1.3.1 / 3.3.0 | Apache-2.0 | Published 2026-06..10; the repo calls itself pre-release. Useful as an **architecture cross-check** (same split), not a dependency |
| `homecore-hap` | 0.1.0-alpha.0 | MIT | Alpha; not a candidate |

**Why `totem-hap-wire` is written clean-room:** (1) Principle 12 — the serious implementations derive from Apple's ADK or HAP-NodeJS; (2) the three interop killers are exactly what a small, vector-tested codec nails down; (3) audit surface ~3–4 kLOC, zero `unsafe`, no crypto maths beyond RustCrypto calls (*estimate*); (4) runtime-agnostic `no_std + alloc` means the same crate moves to Tier 1 later; (5) licence hygiene.

```text
totem-hap-wire/
  tlv8.rs        # encoder/decoder, same-type concatenation, separator, caps
  srp.rs         # 3072-bit group constants, PAD, M1/M2, constant-time compare
  pair_setup.rs  # M1..M6, both roles behind a trait
  pair_verify.rs # M1..M4, both roles
  record.rs      # 2-byte LE AAD, 1024-byte frames, directional counters
  http.rs        # request/response encode, EVENT demux, bounded body
  json.rs        # /accessories, /characteristics models
  model.rs       # service/characteristic IDs, perms, formats, units
totem-hap-model/
  schema_map.rs  # Totem Schema <-> HAP service/characteristic tables
adapter-homekit-bridge/
adapter-homekit-controller/
```

Each state machine is a pure `step(input) -> (outputs, next_state)` with no I/O — the same discipline as a Flow reducer, so it is fuzzable and replayable.

### 4.10 Bridge implementation checklist and first test vectors

- [ ] `id` uppercase, stable, also the Pairing ID; `ci=2`, `s#="1"`, `pv="1.1"`, `md` set, `ff=0`
- [ ] `c#` monotonic, persisted, bumped on any database change, wraps to 1
- [ ] `sf` bit 0 cleared on pair success, set on last-admin removal
- [ ] `sh = Base64(SHA-512(SetupID ‖ DeviceID)[0..4])` with uppercase ID
- [ ] Setup code CSPRNG-generated, degenerate codes rejected, never logged
- [ ] SRP: 3072-bit group, `g=5`, SHA-512, `I = "Pair-Setup"` (10 bytes), hyphenated code, 384-byte `PAD`, HAP-style `M1`
- [ ] HKDF salt/info byte-exact; nonces `0000 0000 ‖ "PS-Msg05"/"PS-Msg06"/"PV-Msg02"/"PV-Msg03"`
- [ ] Persisted 100-attempt counter; single session; `Busy`/`Unavailable`/`MaxTries`/`MaxPeers`
- [ ] Pair-Verify signature order: own key ‖ own ID ‖ peer key
- [ ] Accessory→controller = `Control-Read-Encryption-Key`; controller→accessory = `Control-Write-Encryption-Key`
- [ ] Records: 2-byte LE AAD, ≤1024 B plaintext, 16-byte tag, counter nonces, reset per session, teardown on tag failure
- [ ] `GET/PUT /characteristics`: `207` with `status` on **every** entry; `204` on clean writes
- [ ] `PUT /prepare` + `pid`; `tw` without it ⇒ `-70410`
- [ ] `POST /pairings` admin-only; last-admin removal wipes all; `POST /identify` only while unpaired
- [ ] `EVENT/1.0 200 OK`, never to the originating connection
- [ ] `aid=1` carries only `0x3E` and `0xA2`; ≤150 accessories per shard
- [ ] Long-term key in `vault.sealed`; pairing table in `CommitStore`; setup code `ephemeral`

**Vectors to build first:**

1. TLV8 round trip: a 384-byte value → two items (255 + 129) → byte-identical.
2. Pair-Setup against a recorded controller trace: `M1` and `M2` byte-for-byte (covers the `S` padding question).
3. Pair-Verify against a recorded trace; assert both session keys by comparing encrypted frames.
4. Records: a 1024-byte and a 1025-byte message (the latter must be two frames); a one-bit flip must tear down.
5. `sh` and `X-HM://` for known inputs (§4.1.3, §4.1.4 vectors).
6. `GET /characteristics` with one bad `aid` ⇒ 207 with `0` on the good entry.
7. `PUT /characteristics` on a `tw` characteristic without `pid` ⇒ `-70410`.

---

## 5. `totem-core` on `wasm32` and the 5-rung virtualization-first hosting ladder

**Scope.** Part A is a build-and-CI blueprint for compiling `totem-core` and pure Flow reducers to `wasm32-unknown-unknown` and `wasm32-wasip2` with zero OS leakage. Part B is a hosting ladder from a static binary to browser/Workers WASM. Platform numbers were checked by the originating worker against primary sources in late November 2026; the review re-checked the WASI 0.3 status, the `wasm32-wasip3` tier and the Workers limits.

### Part A — one kernel, every target

### 5.1 The governing invariant

`totem-core` is a **pure decision function over versioned state**, not a runtime. It takes Events and every other nondeterministic input *as data* and returns `Action`s. It owns no socket, thread, timer, file, entropy source or clock; those live in host crates (Principles 3, 8, 11 — a worker report cited Principle 7 here, RV-17).

1. **Nondeterminism enters at the edge.** A clock reading, a random draw, a timer firing, a Route reply are `Ingress` values built by the host. Replay is byte-identical by construction — what the canonical-CBOR reducer contract already promises.
2. **Ports are traits the host implements, not objects the core dereferences.** The same kernel runs under Tokio, a JS event loop, Wasmtime, or a `for` loop in a unit test.

### 5.2 Strict crate DAG

"Builds for `wasm32`" is a property of a *subset* of crates. Arrows point downward only; nothing below `totem-host-*` may name a host crate. The diagram applies two review corrections (RV-17): `totem-core` does **not** depend on `totem-flow` (the Flow engine is an Adapter — PRIMITIVES.md — so the reducer SDK is a sibling library), and `totem-ports` depends on `totem-types` because its traits name shared data types.

```text
          totemd (bin)        totem-cli        totem-playground (cdylib)
               │                  │                    │
   ┌───────────┴──────────┬───────┴────────┬───────────┘
   ▼                      ▼                ▼
totem-host-native    totem-host-wasip2   totem-host-wasm
(tokio, wasmtime,    (wit-bindgen,       (wasm-bindgen,
 nix, rusqlite,       wasi imports)       worker crate)
 mio, hyper)
   └───────────┬──────────┴────────────────┘
               ▼
          totem-ports      ← traits + plain data, #![no_std]
               │
          totem-core       ← kernel            totem-flow  ← reducer SDK, used by the
               │                                   │          Flow-engine Adapter and the playground
               └──────────────┬────────────────────┘
                              ▼
                         totem-schema
                              ▼
                         totem-codec    ← canonical CBOR, domain-separated hashing
                              ▼
                         totem-types    ← Path, ids, Event envelope, Action, Grant, Diagnostic
```

| Crate | Contents | `no_std` policy | Permitted dependencies |
|---|---|---|---|
| `totem-types` | `Path` (structured segments), `ThingId`, `EventId`, `CorrelationId`, Event envelope, `Action`, `Grant`, `SchemaRef`, `Diagnostic` | `#![no_std]` + `alloc`; `std` feature only adds `Error` impls | `serde` (derive, alloc), `hashbrown`, `core` |
| `totem-codec` | Canonical CBOR encode/decode, map-ordering rules, domain-separated digest, length-prefixed batch framing | `no_std` + `alloc` | `serde`, `minicbor` or `ciborium`, one hash crate behind a feature |
| `totem-schema` | Schema descriptors, structural validation, `ephemeral` flag plumbing (SI-12) | `no_std` + `alloc` | `totem-types`, `serde` |
| `totem-flow` | `Reducer` trait, step combinators, `step(state, event, ctx) -> (state', Vec<Effect>)` | `no_std` + `alloc` | `totem-types`, `totem-codec`, `totem-schema` |
| `totem-core` | Kernel: Path tree, Route table, grant check and attenuation, trust/taint clamping, Thing-scoped actuation ledger (SI-23), clock policy (SI-26), `grant_epoch` (SI-25) | `no_std` + `alloc`; `std` never required | `totem-types`, `totem-codec`, `totem-schema` |
| `totem-ports` | `ClockPort`, `RngPort`, `CommitPort`, `SinkPort`, `RoutePort`, `ApprovalPort`, `HostInfoPort` | `no_std` | `totem-types` only |
| `totem-host-native` | Tokio runtime, Wasmtime Tier 1 host, Tier 2 supervisor, transports, SQLite `CommitStore`, filesystem `EventSink` | `std`, never wasm | everything banned below |
| `totem-host-wasip2` | `wit-bindgen` glue for the kernel world | `std` (wasi) | `totem-core`, `wit-bindgen` |
| `totem-host-wasm` | `wasm-bindgen` (browser) and `worker` (Workers) backends, feature-gated | `std` | `totem-core`, `wasm-bindgen` / `worker` |
| `totemd` | Static binary: wires host to kernel; no business logic | `std` | host crates |

**Rule (CI-enforced, §5.6):** `totem-core` and everything beneath it may not name `tokio`, `wasmtime`, `hyper`, `reqwest`, `mio`, `nix`, `libc`, `rusqlite`, `getrandom`, `rand`, `chrono`, `time`, `globset`, `regex`, `anyhow` or `serde_json`.

**Reconciliation with the existing crate DAG (D-5).** [architecture.md](./architecture.md) §6.2 already fixes `totem-schema → totem-protocol → totem-core → totem-server` plus client crates, and the workspace already contains `totem-core`, `totem-protocol`, `totem-server`. The split above is compatible if (*reviewer proposal*): `totem-types` + `totem-codec` sit beneath `totem-schema` (or are folded into it), `totem-protocol` stays between schema and core, `totem-host-native` is the home of what §6.2 calls `totem-server` assembly, and `CommitPort`/`SinkPort` remain host-loop plumbing that hands `Action::Commit`/`Action::Sink` to the `CommitStore`/`EventSink` **Adapters** — never a private storage path (Principle 1, RULES.md rule 1).

### 5.3 The kernel API: push-step, no executor

```rust
// totem-types (original sketch, uncompiled)
pub struct Event { /* id, path, schema, payload: CborValue, cause, taint, time */ }

// totem-core
pub enum Ingress {
    Event(Event),
    Clock(ClockReading),          // wall + monotonic + authentication status
    TimerFired(TimerId),
    Reply { request: RequestId, body: Result<CborValue, RouteError> },
    Entropy(RngDraw),             // bytes already drawn by the host
    ApprovalDecision { request: ApprovalId, decision: Decision },
    LinkState { peer: PeerId, state: LinkState, authority_epoch: u64 },
}

pub enum Action {
    Emit(Event),
    Commit(CommitBatch),                     // to the CommitStore Adapter
    Sink(SinkFrame),                         // to the EventSink Adapter
    Invoke { route: RouteId, request: RequestId, body: CborValue },
    Schedule { timer: TimerId, after_ms: u64 },
    CancelTimer(TimerId),
    RequestApproval(ApprovalRequest),        // host renders typed fields only (SI-27)
    Drop { reason: DropReason },             // taint, expired Grant, ephemeral Schema, loop guard
}

pub struct Kernel { /* state, version, routes, grants, ledger, clock_policy */ }

impl Kernel {
    /// The only mutating entry point. Pure: same inputs, same actions, same state hash.
    pub fn ingest(&mut self, batch: &[Ingress]) -> Outcome;
}

pub struct Outcome {
    pub actions: Vec<Action>,
    pub state_digest: [u8; 32],   // canonical CBOR of state, hashed
    pub diagnostics: Vec<Diagnostic>,
}
```

No `async`, `Future`, `Waker` or timer wheel inside `totem-core`. Batching is explicit because a ~670 ns component-boundary crossing makes one host call per Event wasteful ([17-rust-plugin-runtimes.md](../topics/17-rust-plugin-runtimes.md), a public microbenchmark, not a Totem measurement). **`Ingress` is the whole nondeterminism surface:** a replay harness feeds recorded `Ingress` and must reproduce `state_digest` on x86-64, aarch64, `wasm32-unknown-unknown` and `wasm32-wasip2`.

```rust
// totem-ports (original sketch, uncompiled)
pub struct ClockReading {
    pub wall_ms: i64,
    pub mono_ms: u64,
    pub status: ClockStatus,       // Authenticated | Unauthenticated | Stale { .. }
    pub source: ClockSource,       // Rtc | Ntp | Gps | HostMonotonic | Manual
}

pub trait ClockPort {
    fn read(&mut self) -> ClockReading;
    fn set_wall(&mut self, wall_ms: i64) -> Result<(), ClockError>; // only after authentication
}

pub trait RngPort {
    /// Fills the buffer. Implementations must document their source and its quality.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError>;
}

pub trait CommitPort {
    fn load(&mut self, stream: &StreamId) -> Result<Option<Snapshot>, PortError>;
    fn append(&mut self, batch: &CommitBatch) -> Result<CommitAck, PortError>;
}

pub trait SinkPort  { fn write(&mut self, frames: &[SinkFrame]) -> Result<(), PortError>; }
pub trait RoutePort { fn invoke(&mut self, req: RouteRequest) -> RouteTicket; }  // completion → Ingress::Reply
pub trait ApprovalPort { fn request(&mut self, req: ApprovalRequest) -> ApprovalTicket; }
pub trait HostInfoPort { fn now_boot_id(&self) -> BootId; fn host_kind(&self) -> HostKind; }
```

**Why `ClockStatus` is data, not a method.** SI-26: an unsynchronised clock fails closed. If the kernel asked a port "is the clock good?", replay would depend on when it ran. Instead the host stamps every `ClockReading`, the kernel records transitions (`clock.authenticated`, `clock.lost`) as Events, and Grant expiry decisions are reproducible in an audit.

**Why `RngPort` exists but `totem-core` never calls it.** Ids (128-bit, time-ordered, ULID/UUIDv7-shaped) are minted by the host and arrive inside `Ingress`. The playground host supplies a seeded counter `RngPort`, so a simulation yields stable ids across reloads.

**Determinism rules (normative):**

1. No `HashMap`/`HashSet` may influence output ordering; use `BTreeMap`/`BTreeSet` or sort before emitting.
2. No floating point in canonical state or Events; fixed-point integers with explicit scale.
3. No `usize`/`isize` in canonical encoding.
4. No locale, time zone or calendar formatting in core; `wall_ms` is an `i64`.
5. Every reducer carries `flow_version`; snapshots record the version and the digest of the reducer's canonical source.
6. Effect vectors are emitted in a defined order (route id, then Path, then sequence).
7. Loop guards (`visited` sets) are bounded and the bound is part of the Schema.

### 5.4 Dependency compatibility matrix (pin list for `totem-core` and below)

| Concern | Choice | Exact configuration | Failure mode avoided |
|---|---|---|---|
| Serialization | `serde` 1 | `default-features = false, features = ["derive", "alloc"]` | `std` leak |
| Canonical CBOR | `minicbor` (preferred) or `ciborium` | `minicbor`: `default-features = false, features = ["alloc", "derive"]`; `ciborium`: `default-features = false` + alloc feature (*verify the feature name at pin time*) | Incidental map ordering is not "canonical" |
| Hashing | `sha2` default; `blake3` behind `hash-blake3` | `blake3`: `default-features = false` | `blake3` defaults pull `std`; pick one per build |
| Ids | `ulid` with explicit parts, or an in-house 16-byte newtype | `ulid`: `default-features = false`; mint from `(timestamp_ms, random)` supplied via `RngPort` (*verify signature at pin time*) | Avoids `getrandom` |
| **Entropy (the trap)** | **none in core** | `getrandom` banned below `totem-host-*` | `getrandom` 0.3 fails to compile on `wasm32-unknown-unknown` without the `wasm_js` feature (0.3.4+) or a backend cfg; upstream warns libraries not to enable it [S141][S142]. crates.io now lists `getrandom` 0.4.3 — the behaviour above was verified for 0.3.4 only (RV-19, *unverified* for 0.4) |
| Maps | `hashbrown` | `default-features = false` | Never for canonical ordering |
| Errors | hand-written enums or `thiserror` 2 | `default-features = false` (*verify*) | `anyhow` is `std`-oriented |
| Path matching | **in-house** | — | `Path` is structured (`/house/ground/kitchen/light/main`); segment-wise typed wildcards remove `globset`/`regex` and a ReDoS surface |
| Time | integers only | — | No `chrono`/`time`/tz database in core |
| Tracing | structured `Diagnostic` Events | — | No global state; diagnostics are auditable |
| WASM glue (host only) | `wit-bindgen` 0.46+, `wasm-bindgen`, `worker` | per host crate | `worker` needs the whole graph on `wasm32-unknown-unknown` and excludes Tokio [S136][S122] |

Size: `blake3` + `serde` + `minicbor` at `-Oz` land in the tens of kilobytes each (*estimate*; measure with `twiggy top`).

### 5.5 Two target profiles and the nested-WASM constraint

#### 5.5.1 `wasm32-unknown-unknown`

**Uses:** (a) zero-install browser playground (kernel + Flow SDK + a simulated house of Things); (b) client-side state projection with the same reducer; (c) Cloudflare Workers via the `worker` crate. **Facts:** Tier 2, `std` available, no threads/sockets/filesystem/clock; the JS event loop is the only scheduler; `panic = abort` is the norm [S117].

```toml
[profile.release]
opt-level     = "z"
lto           = "fat"
codegen-units = 1
panic         = "abort"
strip         = "symbols"
```

```bash
cargo build -p totem-playground --target wasm32-unknown-unknown \
  --no-default-features --features "playground,hash-sha2" --release
wasm-opt -Oz --enable-bulk-memory --strip-debug \
  target/wasm32-unknown-unknown/release/totem_playground.wasm -o dist/core.wasm
gzip -9 -c dist/core.wasm | wc -c
```

**Size budget:** target **< 300 KB gzipped** for the whole playground (*estimate*); CI gate at 350 KB with a 300 KB warning; kernel alone well under 100 KB gzip (*estimate*). **Design around:** single thread (`RefCell` is the honest primitive), 32-bit address space, no `Instant`/`SystemTime` (hence `ClockReading`), no `getrandom` (hence `RngPort`).

#### 5.5.2 `wasm32-wasip2` (and the `wasip3` canary)

- `wasm32-wasip2`: Tier 2 since Rust 1.82, `std` supported, output is a **component**, runs on Wasmtime 17+ unmodified [S115][S116].
- WASI 0.3.0 was ratified 2026-06-11 (Component Model async: `async func`, `stream<T>`, `future<T>`); 0.3.x ships every two months; Wasmtime 46+ runs 0.3 by default; `wasm32-wasip3` is Tier 2, first stable in Rust 1.100 [S118][S119][S120][S121]. WASI 0.2 is "stable, superseded" and still runs [S120].
- A worker claim that `tokio` 1.51+ builds for `wasm32-wasip2` sockets is *unverified*, and irrelevant to the kernel.

**Recommendation.** Ship `wasm32-wasip2` as the primary headless target (consistent with "WASI 0.2 only" in [architecture.md](./architecture.md) §7.3 Phase 0); build `wasm32-wasip3` as a non-blocking canary. The kernel has no async surface, so 0.2 → 0.3 is a host-glue change.

```wit
// clean-room sketch
package totem:kernel@1.0.0;

interface bus {
  /// Batch ingress. Returns the actions the host must execute.
  push: func(batch: list<u8>) -> result<list<u8>, kernel-error>;
  /// Opaque canonical state digest for audit and replay checks.
  digest: func() -> list<u8>;
}

interface adapter {
  /// Exported by every Adapter component; called once at instantiation.
  describe: func() -> list<u8>;                 // canonical CBOR AdapterManifest
  on-event: func(event: list<u8>) -> list<u8>;  // canonical CBOR Action list
}

world headless-kernel {
  export bus;
}

world adapter-component {
  import bus;
  export adapter;
}
```

`list<u8>` payloads are canonical CBOR on purpose (WIT types would need re-versioning per Schema change). Typed WIT is reserved for the *capability* surface (egress, secrets, clock), which must be link-checked (SI-2, SI-3). This sketch must be reconciled with the `totem:adapter@1.0.0` world in [architecture.md](./architecture.md) §5.8 rather than replace it (D-5).

#### 5.5.3 You cannot run Wasmtime inside `wasm32`

Wasmtime needs to map and (with Cranelift) execute generated code, relies on OS facilities a wasm guest lacks, and does not target `wasm32` as a host; a 32-bit guest also cannot hold its reservations (*inferred*; stated as a design constraint, not a benchmark). So "ship the Hub as a component and instantiate Adapter components inside it" fails. Three workable models, in adoption order:

1. **Static composition at publish time (WAC).** Kernel and Adapter components are composed into **one** component before distribution; `wac compose`/`wac plug` wires imports to exports and leaves only the outer host's imports [S123][S125]. `wac compose` with an explicit `.wac` file was deterministic where `wac plug` with several plugs was not until a fix — pin the tool and check the digest [S124]. The composed import list *is* the union of granted capabilities, so Gate 2 can diff it.
2. **WASM-hosted Totem is a composed artifact, not a loader.** In the browser and on Workers the Adapter set is whatever was compiled in. User-installed Adapters are a native-Hub feature. Say so in product docs.
3. **Interpreter fallback.** `wasmi` (2.0.4 on crates.io [S105]) is a pure interpreter and may itself compile to wasm (*inferred*; verify size and speed); expect one to two orders of magnitude slowdown (*estimate*). Demo-only. On Workers, V8 can instantiate core modules at runtime, but without the Component Model — the bytes-in/bytes-out ABI the public contract deliberately avoids.

### 5.6 CI enforcement gates

```yaml
# .github/workflows/wasm.yml  (sketch)
jobs:
  core-targets:
    steps:
      - run: rustup target add wasm32-unknown-unknown wasm32-wasip2 wasm32-wasip3 thumbv7em-none-eabihf

      # 1. wasm32-unknown-unknown, minimal feature set
      - run: cargo check -p totem-core --target wasm32-unknown-unknown --no-default-features --features alloc

      # 2. wasm32-wasip2, default core features
      - run: cargo check -p totem-core --target wasm32-wasip2

      # 3. wasm32-wasip3 canary (allowed to fail for one release cycle)
      - run: cargo check -p totem-core --target wasm32-wasip3
        continue-on-error: true

      # 4. OS-leak canary: a bare-metal target has no OS at all
      - run: cargo check -p totem-core --target thumbv7em-none-eabihf --no-default-features --features alloc

      # 5. feature powerset
      - run: cargo hack check -p totem-core --feature-powerset --depth 2 --target wasm32-unknown-unknown

      # 6. dependency allowlist for the core subtree
      - run: cargo xtask os-leak --crate totem-core --target wasm32-unknown-unknown

      # 7. lints that name the banned APIs directly
      - run: cargo clippy -p totem-core --target wasm32-unknown-unknown --no-default-features --features alloc -- -D warnings -D clippy::disallowed_methods -D clippy::disallowed_types

      # 8. licence + duplicate + advisory gate for the workspace
      - run: cargo deny check

      # 9. size budget
      - run: cargo xtask wasm-size --budget-gzip 350000 --warn-gzip 300000

      # 10. replay equivalence across targets
      - run: cargo xtask replay --vectors ci/vectors --targets native,wasm32-wasip2
```

**`cargo xtask os-leak`** (~40 lines): run `cargo tree -e normal -p <crate> --target <t>`, parse crate names, fail on any deny-listed name. It is subtree-precise where `cargo-deny` is graph-wide (`totem-host-native` legitimately uses Tokio).

```toml
# deny.toml — the parts that matter
[bans]
multiple-versions = "deny"
wildcards         = "deny"

# Reviewer note (RV-19): a workspace-wide ban on getrandom/rand cannot hold, because host
# crates legitimately draw OS entropy. Keep these names in the xtask os-leak list for the
# core subtree, and use cargo-deny `wrappers` if a graph-wide ban is still wanted.
deny = [
  { name = "chrono", reason = "time is an Ingress, not a syscall" },
  { name = "anyhow", reason = "core returns typed enums" },
]

[advisories]
yanked = "deny"
```

```toml
# clippy.toml
disallowed-types = [
  "std::time::Instant",
  "std::time::SystemTime",
  "std::fs::File",
  "std::net::TcpStream",
]
disallowed-methods = [
  "std::time::Instant::now",
  "std::time::SystemTime::now",
  "std::thread::spawn",
]
```

**Two gates people forget:** (a) **`cargo semver-checks`** on `totem-types` and `totem-core` — a wasm ABI is a wire format for persisted state; (b) a **determinism gate** — run the same vector corpus natively and under Wasmtime and assert `state_digest` equality.

**Verification debt (check at pin time):** `ciborium` alloc-only feature name; `thiserror` 2 `no_std`; `ulid` constructor signature; `wasmi` build size on `wasm32-wasip2`; `getrandom` 0.4 behaviour.

### Part B — the five-rung hosting ladder

One `totem-core`, five hosts and packaging stories.

### 5.7 Master comparison

| | **Rung 1** static `totemd` | **Rung 2** distroless OCI | **Rung 3** immutable microVM / appliance | **Rung 4** split Hub + Edge radio nodes | **Rung 5** browser / Workers WASM |
|---|---|---|---|---|---|
| **Target user** | Enthusiast with a spare Pi/NUC; macOS LaunchAgent user | Homelab with Compose; TrueNAS/Unraid/K8s operator | Appliance buyer; Proxmox/ESXi household; multi-tenant cloud | Large or awkward building; hypervisor user tired of USB passthrough | Evaluator; cloud-only automation; push relay |
| **Footprint / RAM** | 15–25 MB binary; 40–80 MB RSS (*estimates*) | Image < 30 MB (*estimate*) | Root filesystem 150–400 MB; 256–512 MB RAM (*estimates*); Firecracker VMM overhead ≤ 5 MiB [S126][S127] | Hub as Rung 1/2/3; node 2–8 W, 10–40 MB RSS (*estimate*) | Browser 2–6 MB wasm + heap (*estimate*); Workers 128 MB per isolate [S132] |
| **Cold boot** | ~50 ms (*estimate*) | 0.2–1 s (*estimate*) | 3–8 s to usable Hub (*estimate*); Firecracker ≤ 125 ms to guest init [S126] | Node 10–30 s to radio-ready (*estimate*) | Page load; no server |
| **Radio / USB** | Direct: udev + `DeviceAllow` | `--device` mapping; fragile; no hotplug UX | KVM passthrough is brittle; Firecracker has **no USB** [S127] | **Native** — why this rung exists | None: no mDNS, UDP or USB |
| **Isolation** | Process + systemd sandbox | Namespaces + caps + read-only rootfs; shared kernel | KVM boundary + immutable rootfs (+ dm-verity); Firecracker adds jailer + seccomp [S128] | Split trust: Hub is authority; node holds only its radio's Grants | Origin sandbox; V8 isolate + platform limits |
| **Upgrade / rollback** | Package manager; self-test then symlink swap | Tag pin; rollback = previous tag | A/B slots (RAUC or `systemd-sysupdate`), boot-count fallback, signed payloads [S143][S154] | Hub and each node update independently | The artifact is a URL; Workers keep versions 30 days [S132] |
| **Best fit** | Single home, ≤ 50 Things, one or two radios | Same, container-native operator | Appliance SKU; hardened multi-tenant | Z-Wave in a basement, Zigbee in an attic | Demos, Flows-as-content, cloud connectors |

### 5.8 Rung 1 — static single binary `totemd`

**Targets:** `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, plus `aarch64-unknown-linux-gnu`. musl gives a fully static binary; use a pure-Rust resolver (*inferred*). **Size:** 15–25 MB with Tokio, Wasmtime, rustls, SQLite; a core-only build with Tier 1 feature-gated off ~8–12 MB (*estimates*).

```ini
[Unit]
Description=Totem Hub
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
ExecStart=/usr/libexec/totem/totemd --config /etc/totem/hub.toml
StateDirectory=totem
StateDirectoryMode=0700
RuntimeDirectory=totem
DynamicUser=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=no            # radio access needs serial nodes, see DeviceAllow
DevicePolicy=closed
DeviceAllow=/dev/ttyACM0 rw
DeviceAllow=/dev/ttyUSB0 rw
DeviceAllow=char-usb_device rw
SupplementaryGroups=dialout
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=no     # see note
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
UMask=0077
```

Directives per [S155]. Reviewer adjustments (*inferred*, test before shipping): `DevicePolicy=closed` so `DeviceAllow` is an allowlist; `SupplementaryGroups=dialout` because `DynamicUser` otherwise cannot open group-owned serial nodes; state lives under `/var/lib/totem` via `StateDirectory` (the explicit `ReadWritePaths` line was redundant). `RestrictNamespaces=yes` conflicts with a supervisor that creates namespaces for Tier 2 children — the Tier 2 launcher needs its own unit or a narrower restriction (*reviewer note*). The process that opens a radio node is the transport broker; Adapters receive a byte pipe, never the descriptor (SI-22).

**`MemoryDenyWriteExecute`.** A JIT needs writable-then-executable mappings, so the directive is off while Tier 1 compiles at load. Options: (a) precompile components at install time and load without the compiler — *unverified* whether that load path satisfies the directive; (b) keep it off and rely on the Wasmtime sandbox plus seccomp. Prefer (a) for the appliance if it tests clean.

**macOS.** `LaunchAgent` (per-user) or `LaunchDaemon`; `KeepAlive = { SuccessfulExit = false }`, `ProcessType = Background`, `ThrottleInterval = 30`, logs under `~/Library/Logs/totem`. Bluetooth and some USB access trigger consent prompts a headless daemon cannot answer (*inferred* — the likeliest macOS support issue). No macOS Tier 2 security claim is made in Phase 0–1 ([architecture.md](./architecture.md) §7.3).

**Install.** `curl | sh` is a supply-chain liability; verify a signed manifest first:

```bash
curl -fsSLO https://get.totem.example/totemd-aarch64-linux-musl
curl -fsSLO https://get.totem.example/SHA256SUMS
curl -fsSLO https://get.totem.example/SHA256SUMS.minisig
minisign -Vm SHA256SUMS -P <published-key>   # or cosign verify-blob
sha256sum -c SHA256SUMS --ignore-missing
install -m0755 totemd-aarch64-linux-musl /usr/local/bin/totemd
```

Also publish a Homebrew tap and a Nix flake (`services.totem`).

### 5.9 Rung 2 — distroless OCI container

`scratch` + static `totemd` is smallest; distroless `static` adds CA certificates, a passwd entry and tzdata (all needed). Image target **< 30 MB** (*estimate*).

```bash
docker run -d --name totem \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --user 65532:65532 \
  --cap-drop=ALL --security-opt no-new-privileges \
  --network host \
  -v totem-state:/var/lib/totem \
  -v totem-events:/var/lib/totem/events \
  --device /dev/serial/by-id/usb-Example_Radio_0001:/dev/totem-radio \
  ghcr.io/totem/totem:1.4.2
```

(RV-18: the worker's command bind-mounted the serial node with `-v`, which does not grant device-cgroup access; `--device` does. The non-root UID also needs the node's group.)

- **`--network host`** on Linux: mDNS/SSDP need LAN multicast, which the default bridge does not carry; on desktop container runtimes for macOS the container sits in a VM and never sees LAN mDNS (*inferred*). Offer `macvlan` and document degraded discovery.
- **Two volumes:** `CommitStore` and `EventSink` are separate Adapters (Principle 8) with separate backup policies.
- **Read-only rootfs + tmpfs:** a compromised Adapter persists nothing outside the declared volumes.
- **Kubernetes:** `StatefulSet`, one PVC, `hostNetwork: true` + `dnsPolicy: ClusterFirstWithHostNet`, matching `securityContext`. **TrueNAS SCALE / Unraid:** a catalog entry with the same two volumes and host networking.

### 5.10 Rung 3 — immutable microVM / appliance

**What Home Assistant OS does (fair description):** Buildroot Linux, SquashFS (LZ4) read-only root, ZRAM, Docker, the Supervisor as a container driving Core and apps as containers, **RAUC** OTA with two slots, AppArmor [S147][S14]. It already has atomic A/B updates.

**Real friction a Totem appliance avoids:**

1. **A mutable privileged orchestrator.** Supervisor state and Docker's database must agree. Totem has no in-box orchestrator: one `CommitStore`, one `EventSink`, both removable Adapters.
2. **Container tax.** Each app carries its own userland. Tier 1 components share one runtime; a component call is ~670 ns vs 11–100 µs for a local out-of-process call ([17-rust-plugin-runtimes.md](../topics/17-rust-plugin-runtimes.md)).
3. **USB passthrough** is the recurring failure; the appliance ships *expecting* network radios (Rung 4).
4. **Upgrade coupling.** OS + Supervisor + Core + apps move on different cadences; a Totem appliance versions one artifact and one data schema.

#### 5.10.1 Proxmox VE / KVM `qcow2`

Build with `mkosi` [S156] or `debootstrap` + `systemd-repart` [S144]:

| Partition | Content | Mount | Verification |
|---|---|---|---|
| ESP | Bootloader entries, kernel + initrd for slots A and B, update transfer definitions | `/efi` | Signed UKI |
| `root-a`, `root-b` | erofs or squashfs root, immutable | `/` | dm-verity; root hash in the signed UKI |
| `data` | LUKS2-encrypted `CommitStore` + `EventSink` | `/var/lib/totem` | Key sealed to TPM2 PCRs where present; passphrase is recovery-only (consistent with the `NoSealedSecrets` profile, [security-model.md](./security-model.md) §3.4) |

(The worker's table listed the ESP twice under two mount points; merged in review.)

**A/B updates.** `systemd-sysupdate` updates files, directories or partitions, keeps current + next, swaps only after a complete verified download — but is **experimental** [S143]. **RAUC** is mature, with slot status and boot-attempt rollback, and is what Home Assistant OS uses [S154][S147]. **Recommendation: RAUC for the appliance, `sysupdate` for developer images**, plus a CI job that exercises a failed-update rollback.

**First boot.** cloud-init via Proxmox: `qm create`, `qm importdisk <vmid> totem.qcow2 <storage> --format qcow2`, `qm set <vmid> --ide2 <storage>:cloudinit --ciuser totem --sshkeys … --ipconfig0 ip=dhcp`, `qm template <vmid>` [S145][S146]. Ship `qcow2` and OVA; enable the guest agent (`--agent enabled=1`). Pick cloud-init *or* Ignition, not both.

#### 5.10.2 Firecracker microVM [S126][S127][S128][S129]

| Fact | Value |
|---|---|
| VMM start → API socket | ≤ 8 CPU ms; wall-clock 6–60 ms, typically ~12 ms |
| Memory overhead | ≤ 5 MiB at 1 vCPU / 128 MiB guest |
| Boot to guest init | ≤ 125 ms from `InstanceStart` (minimal kernel/rootfs, serial off); snapshot restore faster (third-party [S129]) |
| Device model | `virtio-net`, `virtio-balloon`, `virtio-block`, `virtio-vsock`, serial console, minimal keyboard controller. **No USB, no PCI passthrough** |
| Jailer | cgroups, mount namespace + `pivot_root` into a per-VM chroot, optional PID namespace, closes all but required fds, drops to non-root, then execs |
| Seccomp | Per-thread allowlists before guest code runs; ~24 / ~31 / ~50 syscalls for vCPU / API / VMM threads (third-party count [S129]); never ship `--no-seccomp` |

**Fits (compute only):** (1) Tier 2 Home Assistant Python workers, one microVM each — a breakout is a KVM escape, not a process escape; (2) multi-tenant cloud Hub — one microVM per tenant, snapshot-restored, `virtio-vsock` control channel (guest connects to host CID 2; host-initiated connects write `CONNECT <port>\n` to a Unix socket). microVM options are deferred to Phase 2/3 in [architecture.md](./architecture.md) §7.3. **Does not fit:** any radio — radios stay on the host and cross `virtio-vsock` as framed byte pipes (the Rung 4 transport, and SI-22).

```rust
// Host-side supervision sketch (original, illustrative, uncompiled)
let cfg = MicroVmConfig::new(vm_id)
    .kernel("/srv/totem/vmlinux")
    .rootfs("/srv/totem/rootfs.erofs", ReadOnly)
    .vcpu(1).mem_mib(256)
    .vsock(uds("/run/totem/vm-42.vsock"), guest_cid(3))
    .serial_none();

jailer::spawn(&cfg, JailerOpts {
    uid: vm_uid(vm_id), gid: vm_gid(vm_id),
    chroot_base: "/srv/totem/jail",
    new_pid_ns: true,
    resource_limits: Limits { nofile: 1024, fsize_mib: 64 },
})?;
```

#### 5.10.3 Apple Virtualization.framework

The same `aarch64` appliance runs through `VZVirtualMachine` with VirtioFS for shared state and bridged virtio networking so mDNS behaves like a real machine (*documented API; verify guest setup per OS release*).

| USB timeline | Status |
|---|---|
| macOS 15 | `VZUSBController` + XHCI configuration, attach/detach API [S137][S140]; practical passthrough was mass storage only |
| macOS 27 / WWDC26 | Accessory Access framework + USB passthrough device configuration with user-visible attach/detach and hot-plug; needs a claim-accessory capability [S138][S139] |
| Caveat | Isochronous interfaces reportedly unsupported; serial radios are interrupt/bulk and so plausible — community report without a citable URL, *unverified* (RV-21) |

**Design consequence:** do not promise USB passthrough on macOS. Make the Mac a *Rung 4 Hub* with radios on network nodes; USB is a bonus when the platform allows.

### 5.11 Rung 4 — split Hub + Edge radio node federation

```text
        ┌──────────────────────────────┐
        │  Compute Hub                 │   VM / Mac mini / NUC / VPS
        │  totem-core + Tier 1 wasm    │
        │  CommitStore, EventSink      │
        └──────┬───────────┬───────────┘
               │ Noise_IK  │ Noise_IK          (outbound from nodes; NAT is a non-issue)
        ┌──────▼─────┐ ┌───▼────────┐ ┌──────────────┐
        │ Edge Node  │ │ Edge Node  │ │ Edge Node    │
        │ attic      │ │ basement   │ │ hallway      │
        │ Zigbee RCP │ │ Z-Wave     │ │ BLE proxy    │
        └────────────┘ └────────────┘ └──────────────┘
```

**RF placement and compute placement are different physical problems.** Rung 4 decouples them and deletes the hypervisor USB-passthrough problem. It is PRIMITIVES.md's "Many Totems" case: a federation Adapter bridging two buses.

| Option | What it is | Verified facts | Price | Verdict |
|---|---|---|---|---|
| **SMLIGHT SLZB-06M** | EFR32MG21 (802.15.4) + ESP32 (LAN/Wi-Fi) + LAN8720 Ethernet + CP2102; PoE 802.3af | Coordinator or router, remote firmware update [S148] | $49.99 [S149]; $39.99 [S150]; €34.99 at one EU retailer [S157] | **Best "buy today" radio node**; not $20 |
| **ESP32-C6 board** | RISC-V 160 MHz, 512 KB SRAM, 4–16 MB flash, Wi-Fi 6, BLE, 802.15.4 | One 2.4 GHz radio shared between Wi-Fi and 802.15.4; no MMU [S151][S152] | $9.50 [S151]; €8.95 [S152] | **Radio co-processor, not a Hub** — the honest $20 node |
| **ESP32-S3 PoE board** | BLE proxy class | none verified | ~$15–25 (*unverified*) | BLE coverage; not a compute node |
| **Small Linux SBC + PSU + SD** | Real Linux, real `totem-edge` daemon, USB radio | price not verified | ~$25–35 (*estimate*) | The only ~$20-class node that can run local fallback logic |

**Correction to the brief:** "a $15–30 node that runs `totem-edge`" and "ESP32-C6" are different products. Budget **two node classes**: radio bridges ($8–15) and compute edges ($25–50).

**Wire model, per node class:**

- **Option 1 — byte-pipe bridge (ship first).** The node forwards framed UART bytes over a mutually authenticated channel; the Hub terminates the pipe in a Tier 2 radio Adapter, so **no Zigbee/Thread/Z-Wave logic moves to the node**. RFC 2217 is the reference shape [S153]; Totem defines its own minimal framing instead of Telnet negotiation. Original sketch: `MAGIC(2) | VER(1) | FLAGS(1) | LEN(u16) | SEQ(u32) | PAYLOAD`, a `FLAGS` bit for modem-line changes, a keepalive every 5 s, and a `SEQ` gap raising a resynchronisation Event.
- **Option 2 — full bus federation.** The node runs `totem-core` (or a reduced kernel) and owns a Path subtree; `adapter-federation` runs on both ends. Needed for **local fallback**.

**Federation semantics:**

- **Transport security.** Noise_IK over TCP with static keys pinned at pairing (or mTLS from a Hub-local CA); mutual authentication, per-node keys, fingerprint shown on both ends. Use an audited implementation (`snow`, 0.10.3 on crates.io [S105]) — clean-room design, vetted primitives.
- **`visited` loop guard.** Bounded hop list (max 8) on every federated Event; a node that sees its own id drops the Event and emits `federation.loop_dropped` (PRIMITIVES.md invariant 2).
- **`authority_epoch`.** The Hub increments it on every Grant or config change; a node rejects anything stamped with an older epoch (SI-25, SI-30).
- **Partition behaviour.** The node keeps its last known Grants, its local safety Flows and a bounded buffer of **observation Events**. It does not keep cloud egress, approval prompts, or anything time-bounded past clock authentication (SI-26). On reconnect: exchange `(epoch, last_seq)`, replay observations, re-derive authority, emit `federation.reconciled`. **Requests are never resumed from a queue: only `comfort` requests may queue offline, and `security`/`safety` requests are rejected on link loss (SI-30)** — RV-20 tightens the worker's "replays its buffer".
- **Hard safety rule.** Nothing in a local safety path may traverse the network (SI-9).

**"Totem One" building block.** [29-hardware-hub.md](../topics/29-hardware-hub.md) already recommends separating compute from radios. Rung 4 makes the Hub a commodity box and the radio nodes the SKU; a user who outgrows the Hub keeps every node and every Path.

### 5.12 Rung 5 — browser playground and Cloudflare Workers / Durable Objects

**Browser playground.** Kernel + `totem-flow` + a simulated house on `wasm32-unknown-unknown`. `ClockPort` = `performance.now()`; `RngPort` = seeded counter; `CommitPort` = memory (optionally IndexedDB). It must run the **same reducer binary** as the Hub and show a denial with the **same typed reason** the Hub would emit.

**Workers + Durable Objects — platform facts** [S130][S131][S132][S133][S134][S135]:

| Dimension | Value |
|---|---|
| Memory per isolate | **128 MB** (re-verified) |
| CPU time | Free 10 ms/request; Paid default 30 s, up to 5 min; alarm/cron/queue handlers 15 min wall time |
| Worker size / startup | 64 MiB; 1 s (re-verified) |
| DO storage | **10 GB** per SQLite-backed object (Paid; 1 GB Free); key+value ≤ 8 MB; row/BLOB ≤ 8 MB |
| DO SQL limits | ≤ 100 columns/table; 100 KB statement; 100 bound parameters |
| Pricing (Paid) | 1M requests/month then $0.15/M; 400k GB-s then $12.50/M GB-s; rows read 25B then $0.001/M; rows written 50M then $1.00/M; SQL storage 5 GB-month then $0.20/GB-month (billing since 2026-01-07) |
| Outbound connections | **6 simultaneous** waiting for headers per invocation (re-verified) |
| WebSockets | Hibernation API; attachment ≤ 16 KiB; only when the DO is the server |
| Version retention | 30 days (re-verified); a "100 versions" count is *unverified* |

| Totem | Workers / DO |
|---|---|
| `CommitStore` | DO SQLite (one DO per site) |
| `EventSink` | Append-only SQLite table with retention; object storage for cold archive |
| `ClockPort` | DO Alarms + platform time stamped **`Unauthenticated`** unless a trusted source is configured — so no time-bounded Grants are authored there (SI-26, D-8) |
| Subscriptions / push relay | Hibernating WebSockets |
| Federation peer | One DO per link; outbound WSS from the home Hub |
| Route to cloud APIs | `fetch`; the 6-connection cap forces batching or alarm-driven polling |

**Honest gaps:** no mDNS, UDP, multicast, USB, BLE or LAN visibility; CPU is metered (a big replay is a cost event); 128 MB forbids large in-memory projections. **The only coherent cloud architecture is Rung 4 + Rung 5 together:** the home Hub is authority and radio owner; the cloud object is a federation peer for connectors with no LAN presence and a push relay. It never holds an actuation path to a Thing it cannot reach.

### 5.13 Decision guide, risk register, open questions

| If the user… | Ship |
|---|---|
| has a spare Pi/NUC and a terminal | Rung 1 (Homebrew/Nix on macOS) |
| already runs Compose/TrueNAS/Unraid | Rung 2, two volumes, host networking |
| wants an appliance and owns a hypervisor | Rung 3 `qcow2` + cloud-init, RAUC slots, LUKS data partition |
| is building a product SKU | Rung 3 + Rung 4 bundle; Rung 1 as the recovery image |
| has a big/awkward house, or any Z-Wave | Rung 4 first, then 1/2/3 for the Hub |
| wants to evaluate without installing | Rung 5 playground with the real engine |
| wants cloud connectors and no RF | Rung 5 Workers, only as a federation peer of a home Hub |
| offers multi-tenant Totem | Rung 3 Firecracker, one microVM per tenant, vsock-only control plane |

| Risk | Where it bites | Mitigation |
|---|---|---|
| WASI 0.3 churn; 0.2 superseded but dominant | Adapter packaging, Rung 5 | Async-free core; ship `wasip2`, canary `wasip3`; pin Wasmtime (v51.0.0 was current when topic 17 was written [S158]) |
| `systemd-sysupdate` experimental | Rung 3 rollback | RAUC for the appliance |
| Firecracker has no USB | Rung 3 cloud Hub | Radios on the host; byte pipes over vsock |
| Apple USB passthrough newer and narrower than assumed | Rung 3 macOS | Mac as Rung 4 Hub; test serial radios |
| Workers 6-connection cap, 128 MB isolate | Rung 5 | One DO per link/provider; batch and alarm-driven polling |
| $20 node expectation vs reality | Rung 4 BOM | Two node classes |
| Entropy/JS-glue crates leaking into core | Part A | `RngPort` + `xtask os-leak` + bare-metal `check` |
| Determinism drift across targets | Replay, audit, federation | Cross-target `state_digest` gate; `cargo semver-checks` |
| `MemoryDenyWriteExecute` vs JIT | Rung 1 hardening | Precompile if it tests clean; else document the trade-off |
| Five rungs = five support matrices | Two-person team | Ship Rung 1 + Rung 2 only until Phase 2 (D-6) |

Open questions: (1) does the Hub need Tokio at all, or does a single-threaded loop shrink Rung 1 and simplify parity (two-week spike)? (2) RAUC vs `sysupdate` long-term; (3) does the registry publish WAC compositions or components plus a resolver (Gate 2 argues for compositions)? (4) where does a cloud peer's clock authority come from (SI-26)? (5) is a $35–50 radio node acceptable in a "$20 node" story — decide against a real house.

---

## 6. Cross-cutting engineering risks, principle tensions and open decisions

### 6.1 Review findings (what the audit caught and changed)

| ID | Track | Finding | Resolution in this document |
|---|---|---|---|
| RV-1 | Scorecard ↔ HAP | Two names for the same Adapters (`adapter-hap-*` vs `adapter-homekit-*`), and the scorecard assumed a Python implementation ("Tier 2 while Python") | Unified on `adapter-homekit-bridge` / `adapter-homekit-controller`; clean-room Rust; Tier 2 confined process for v1 |
| RV-2 | Scorecard | "Tier 0" used for the OS A/B image and for "core policy" | Tiers are Adapter execution tiers only; enforcement is core, policy is an Adapter (PRIMITIVES.md decision 3) |
| RV-3 | Scorecard | "Gate 1–4" for the public registry | [security-model.md](./security-model.md) §7.3 has six gates; Gate 5 advisory, Gate 6 signed identity + revocation |
| RV-4 | Scorecard | Statistic denominators: "recorder 78.8 %" does not match the data (the `recorder` integration key is 14.5 % of reporting installs; 588,286 engine reports ≈ 78.5 % of 749,225 active); energy 42.5 % vs 43.2 % by denominator; the 23.3 % figure is the legacy custom domain, not the built-in Marketplace (58.1 %) | Figures restated with denominators; the 78.8 % claim dropped |
| RV-5 | Scorecard ↔ architecture | Phase order differs from [architecture.md](./architecture.md) §7.3 in three places | Decisions D-2, D-3, D-4 |
| RV-6 | Marketplace ↔ architecture | architecture §2.4 says the PR "merges" in Sep 2026 | Verified: opened 2026-09-28, merged 2026-10-01, shipped 2026-11-04; note left for that file's owner (not edited, per AGENTS.md rule 6) |
| RV-7 | Marketplace ↔ security model | Catalog example gave a Published-tier Adapter matchers | Corrected to Verified; catalog builder must reject lower tiers |
| RV-8 | Marketplace | "58.1 % of active installations" is HA's wording; the arithmetic is 344,720 / 593,244 reporting installs | Restated |
| RV-9 | Marketplace | Broken relative link to the discovery topic; `render_readme` status | Link fixed; claim kept as *unverified* |
| RV-10 | HAP | SRP username `Pair-Setup` described as 9 bytes | It is 10 bytes |
| RV-11 | HAP | Read/Write key-direction prose contradicted itself mid-paragraph | Single authoritative mapping and a per-role table (§4.4) |
| RV-12 | HAP | `/accessories` example attached wrong type IDs (e.g. `Name 0x23` as a bool) | Example rewritten with correct IDs and formats |
| RV-13 | HAP | Speaker service given as `0x90`; Fan `0xB7` paired with `On` | Verified: Speaker is `0x113`; `0xB7` (Fan v2) uses `Active 0xB0`; legacy Fan is `0x40` |
| RV-14 | HAP | Was `-70408` really absent from Apple's ADK? | Confirmed absent; kept as implementation-only |
| RV-15 | HAP | One quoted line of third-party C; a typo citing "Screen 12"; an `intent.actuate` Event name that bypasses RULES.md rule 3; table numbers from an older spec edition | Code line removed and described in prose; Principle 12; write path now emits a request Event; numbering caveat added |
| RV-16 | HAP | `aid`/`iid` range and reserved-`iid` prose was self-contradictory | Stated as an engineering bound + *unverified* spec bound |
| RV-17 | Hosting | Principle miscitation; `totem-core → totem-flow` dependency contradicts "the Flow engine is an Adapter"; `totem-ports` declared "zero deps" while naming shared types | DAG corrected (§5.2); reconciliation with architecture §6.2 is D-5 |
| RV-18 | Hosting | Container example bind-mounted a serial node with `-v` | `--device`; SI-22 note |
| RV-19 | Hosting | Workspace-wide `cargo-deny` ban on `getrandom`/`rand` cannot hold (host crates need entropy), and crates.io now lists `getrandom` 0.4.3 | Ban moved to the core-subtree check; 0.4 behaviour *unverified* |
| RV-20 | Hosting ↔ security model | "Node replays its buffer" on reconnect could resume stale requests | Observations replay; requests never resume (SI-30) |
| RV-21 | Hosting | A USB-passthrough caveat cited a discussion thread with no URL; "100 retained versions" on Workers | Both *unverified*; other Workers limits re-verified |
| RV-22 | Hosting | systemd unit: `DeviceAllow` without `DevicePolicy`, dynamic user without serial group, redundant `ReadWritePaths`, `RestrictNamespaces` vs a Tier 2 launcher; `std::thread::spawn` listed as a type; ESP listed twice in the partition table | Adjusted and labelled *inferred*; test before shipping |
| RV-26 | Scorecard | Protocol "waves" were not mapped to phases, and HomeKit appeared in no phase build list | Wave → Phase map added (§2.2); HomeKit placed in Phases 1–3 (*reviewer placement*) |
| RV-30 | Scorecard | Uncited claim about MCP feature deprecation | Marked *unverified* |

No worker report contained a local filesystem path, a secret, personal data or private conversation content. Vocabulary slips ("device", "integration" for Totem's own concepts) were normalised.

### 6.2 Principle tensions

**T1 — Principle 8 vs energy, long-term statistics and backups (the largest).** "The server knows nothing by default" collides with the two features households value most after control. Demand is real: energy on 251,900 installs, backups on 95.8 % [S1]. Principle 8's last sentence permits a rolling-retention default; it does not obviously cover hourly-forever statistics or a snapshot store. *Proposal:* three separately named, separately removable Adapters — `storage.rolling` (14 days), `energy.archive` (rollups), `backup.snapshot` (on demand) — an explicit "keep history?" question at onboarding, and the CI-tested `realtime` profile with none of them. Needs a decision record (D-1).

**T2 — Principle 9 vs dashboards.** No UI in core is easy; no UI *product* is not (frontend on 92.8 % [S1]). *Proposal:* exactly one first-party generated client (web + TUI + CLI); configurable dashboards are a Phase 4 client feature. Layout data must live in a client store or an Adapter, never core.

**T3 — Principle 1 vs the mirror.** `adapter-ha-link` is the most valuable Adapter and the least pure: it re-exposes another system's model. *Proposal:* strictly an input Adapter with per-Thing, revocable authority and no privileged path. Purity test: deleting it leaves the core running with fewer Things, not with broken Flows.

**T4 — Principle 5 vs cameras.** A video stream is not a value that is pushed or pulled. The Event carries a handle (PRIMITIVES.md invariant 10); the Grant shape for "who may open it, for how long" is still undefined.

**T5 — Principle 10 vs Principle 6.** An agent needs semantics ("this is a lock") but "lock" is a device word. *Proposal:* semantics live in Schemas and in the owner-signed risk binding (SI-7), never in core code.

**T6 — Principle 3 vs imported history.** The mirror produces a snapshot with no history; recorder import is a one-way Adapter read. *Lean:* imported history may look like native history but is tagged `source: ha.import` so replay and audit can tell them apart.

**T7 — Principle 1 vs kernel ports.** `CommitPort`/`SinkPort` are a host-loop convenience. If they ever become a storage path that a third-party storage Adapter cannot also use, built-ins have a private hook (RULES.md rule 1). Keep them as pure plumbing to the Adapter contract (D-5).

**T8 — Principle 12 vs verifying constants.** Protocol constants in §4 were confirmed by reading public reference source (Apache-2.0 and others) for *values*, and nothing was copied. Principle 12 says "check licences before even quoting"; whether reading reference source to confirm a constant is acceptable practice, and which sources contributors working on `totem-hap-wire` must not read at all (see `micro_hap`, §4.9), should be written down in [25-licensing-clean-room.md](../topics/25-licensing-clean-room.md) or a decision record.

### 6.3 Cross-cutting engineering risks

| ID | Risk | Why it matters | Mitigation / owner action |
|---|---|---|---|
| R-1 | Catalogue and UX gap (6,158 catalog repos; 58.1 % reach) | The trust argument is not heard if install/update ergonomics are worse | §3.8 parity list; mirror-first migration; measure time-to-first-controlled-Thing |
| R-2 | Approval fatigue on capability widening | Turns the capability diff into a click-through | Rate cap, silent narrowing, batching; measure approval rates before any public listing |
| R-3 | "Sandboxed" is per-tier | Radios, LAN listeners and Python workers are Tier 2 | State the claim per tier everywhere; SI-22 byte pipes |
| R-4 | HAP specification licence | Non-commercial terms; Apple no longer distributes R2 | Research-only until a product path (MFi or a Matter bridge) is chosen (D-9) |
| R-5 | SRP side channels | Variable-time big-integer exponentiation with a low-entropy setup code | `crypto-bigint` with a verified constant-time path; persisted attempt counter; `subtle` comparisons |
| R-6 | WASI 0.2 → 0.3 transition | Tooling split across two generations | Async-free kernel; `wasip2` primary, `wasip3` canary |
| R-7 | Mirror maintenance | The hub's WebSocket surface drifts; the token is broad | Contract tests against pinned hub versions; read-only token where possible; vault-held (D-10) |
| R-8 | Support matrix explosion | Five hosting rungs × three OS families for two people | D-6 |
| R-9 | Analytics sample bias | Opt-in data; every share is a reach ceiling | Never quote a share as device share; re-read before publishing |
| R-10 | Phase-order drift between documents | Two roadmaps with different orders become none | Resolve D-2..D-4 in one decision record and update both files |
| R-11 | Unverified constants shipping as fact | Items tagged *unverified* in §4 and §5 | Each becomes a test vector or a pin-time check (§4.10, §5.6) |

### 6.4 Open decisions for the founders

| ID | Decision | Options | Reviewer recommendation |
|---|---|---|---|
| D-1 | Does the default profile ship storage, and does first boot ask? Is "hourly forever" a storage Adapter or a view rebuildable from a compact Event archive? | Ship `standard` vs `realtime` by default; archive vs derived view | Ask at first boot; derived view over a compact archive is purer and probably cheaper (*inferred*) |
| D-2 | When does `adapter-ha-host` land? | Phase 2/3 (architecture §7.3) vs Phase 4 (scorecard) | Phase 4 unless the Phase 2 shadow run shows the mirror cannot retire a household's old hub |
| D-3 | When are session taint, host-rendered approvals and the actuation ledger built? | Phase 0 (architecture §7.3) vs Phase 3 (scorecard) | **Enforcement in Phase 0** (the canonical taint test is already a Phase 0 exit test there); agent-facing Adapters (`adapter-mcp` writes, `adapter-wyoming`) in Phase 3 |
| D-4 | Native Matter-server and Z-Wave-server Adapters | Phase 1 (architecture) vs Phase 2 (scorecard) | Phase 2; ESPHome stays Phase 1 in both |
| D-5 | Crate DAG and WIT world reconciliation | Adopt §5.2 names beside architecture §6.2; merge `totem:kernel` with `totem:adapter@1.0.0` | One decision record freezing crate names, the `Ingress`/`Action` surface and a single WIT package |
| D-6 | Which hosting rungs are supported, when? | All five vs staged | Rung 1 + Rung 2 through Phase 1; Rung 4 byte-pipe node in Phase 2; Rung 3 appliance and Rung 5 after |
| D-7 | HomeKit long-term key custody | Vault signs on the Adapter's behalf (key never leaves `vault.sealed`) vs direct-secret mode with LAN-only egress (SI-2) | Vault-side signing; direct mode only if latency on Pair-Verify proves unacceptable (*inferred*) |
| D-8 | Clock authority for a cloud federation peer | Non-time-bounded work only vs a signed time source | Non-time-bounded only until a signed source exists (SI-26) |
| D-9 | Outbound Apple/Google path for a product | HomeKit bridge (licence-constrained) vs certified Matter bridge (permanent certification cost) vs both | Decide before any HomeKit Adapter leaves research status |
| D-10 | Mirror write authority and token custody in Phase 0 | Read-only until per-Thing handoff exists; `vault.sealed` is Phase 1 in architecture §7.3 | Read-only in Phase 0; token under the `NoSealedSecrets` profile with a read-only scope until the vault lands |
| D-11 | Registry shape | Publish WAC compositions vs components + resolver; discovery catalog in OS image vs registry vs both; silent unchanged-capability updates vs "notify" for 90 days | Compositions for WASM-hosted targets only; catalog in both; notify-first for new lineages |
| D-12 | The one Phase 0 client | Web vs TUI vs CLI-first | Generated CLI + TUI plus a minimal web view (the adoption surface) |
| D-13 | Presence Grant language | How to express "derive `presence@1` but never retain coordinates" | `ephemeral` input Schema + a derived non-ephemeral Schema; Grant wording unresolved |
| D-14 | Runtime choice for the Hub | Tokio vs a single-threaded loop | Two-week spike before committing |

---

## 7. Consolidated actionable execution checklist (next 90 days / Phase 0–2)

### 7.1 Next 90 days (Phase 0 — "Spine + Mirror")

**Decision records (`docs/decisions/NNNN-title.md`, both founders sign):**

- [ ] ADR: freeze the six primitives and the kernel surface (`Ingress`, `Action`, `Outcome`, determinism rules §5.3) — D-5
- [ ] ADR: crate DAG and names (reconcile §5.2 with [architecture.md](./architecture.md) §6.2) — D-5
- [ ] ADR: default storage profile and first-boot question — D-1, T1
- [ ] ADR: unified phase order across this file and architecture §7.3 — D-2, D-3, D-4
- [ ] ADR: hosting rungs supported per phase — D-6
- [ ] Note: clean-room reading rules for protocol work — T8

**Crates:**

- [ ] `totem-types`, `totem-codec`, `totem-schema` (`no_std + alloc`), `totem-protocol`
- [ ] `totem-core` kernel: Path tree, Route table, grant check + `grant_epoch`, bus-owned causality/time, `retained` Schemas, lanes, Thing actuation ledger, clock policy
- [ ] `totem-ports`, `totem-host-native`, `totemd`
- [ ] `totem-flow` reducer SDK (sibling of core) + replay harness
- [ ] Schema codegen → OpenAPI 3.1, TypeScript client, CLI, MCP catalog, with a drift check

**Adapters:**

- [ ] `adapter-ha-link` — read-only WebSocket mirror with per-Thing authority epoch
- [ ] `adapter-mqtt-ha-discovery` — skeleton, one real Zigbee2MQTT bulb mirrored
- [ ] `storage.rolling` (`EventSink`) and `config.store` (`CommitStore`) — present in `standard`, absent in `realtime`
- [ ] One generated web view + CLI

**CI gates (all blocking unless noted):**

- [ ] `cargo check -p totem-core` on `wasm32-unknown-unknown`, `wasm32-wasip2`, `thumbv7em-none-eabihf`; `wasm32-wasip3` non-blocking
- [ ] `cargo xtask os-leak`, `cargo hack` feature powerset, Clippy disallowed types/methods, `cargo deny check`, `cargo semver-checks`
- [ ] `cargo xtask replay` — native vs `wasm32-wasip2` `state_digest` equality
- [ ] `cargo xtask wasm-size` — 350 KB gzip budget
- [ ] Device-word lint on core; no filesystem-write symbol in core; no secret type linked into `totemd`
- [ ] Zero-storage profile boots and passes conformance
- [ ] Push/pull equivalence; forged-causality fuzz target; mirror kill/restart loses nothing
- [ ] Generated-surface drift check
- [ ] Local manifest verification + Gate 2 capability/closure diff + Gate 3 static scan on first-party Adapters. **No public registry.**

**Exit:** the six gates of §2.3 Phase 0.

### 7.2 Phase 1 (months 3–6)

- [ ] `adapter-mqtt` + `adapter-mqtt-ha-discovery` GA; `adapter-esphome` (Tier 1) GA
- [ ] Flow engine Adapter with `totem flow simulate --since 14d`; committed timers
- [ ] `adapter-mobile` (notifications, actionable buttons, sensor/location ingest with an `ephemeral` location Schema); `adapter-presence`
- [ ] `backup.snapshot` MVP (encrypted, signed, per-Adapter)
- [ ] `vault.sealed` + `auth.broker` as separate Tier 2 processes (per architecture §7.3); mirror token moves into the vault
- [ ] `totem-hap-wire`: TLV8, SRP, Pair-Setup/Verify, records — the seven vectors of §4.10 green, fuzz targets for the TLV8 and HTTP parsers
- [ ] Registry groundwork (still closed): registry-run rebuild (Gate 1), Gate 4 smoke suite with egress trace, TUF targets + revocation (Gate 6), signed matcher catalog format (`totem.discovery.catalog@1`) with a size measurement
- [ ] Rung 2 OCI image published alongside Rung 1 binaries, both signed
- [ ] **Exit:** the six gates of §2.3 Phase 1

### 7.3 Phase 2 (months 6–12)

- [ ] `adapter-zigbee` (native), `adapter-zwave`, `adapter-matter` (Tier 2, server children) — subject to D-4
- [ ] `energy.rollup`, `energy.tariff`, optional `energy.archive`; deterministic replay test
- [ ] Per-Thing authority handoff in the client; 14-day shadow run with a divergence threshold
- [ ] `totem-hap-model` + `adapter-homekit-bridge` (single shard, ≤150 Things), gated on D-7 and D-9
- [ ] Rung 4 byte-pipe Edge node (one supported radio bridge) + `adapter-federation` link with `visited` and `authority_epoch`
- [ ] `adapter-hacs-import` prototype (manifest-only matcher import) — only if D-2 keeps hosted workers in scope
- [ ] **Exit:** the five gates of §2.3 Phase 2

### 7.4 Standing rules for every item above

1. Walk the RULES.md ladder and stop at the first "yes"; only the kernel-surface freeze is a core change.
2. Every Adapter ships a manifest with Schemas, Grants and sandbox capabilities; CI rejects one without it.
3. Every number tagged *estimate* gets a measurement task before it appears in a public claim.
4. Every item tagged *unverified* becomes a test vector, a pin-time check or is deleted.

---

## 8. Sources

All URLs are public. Repository documents: [PRINCIPLES.md](../../PRINCIPLES.md) · [RULES.md](../../RULES.md) · [research/PRIMITIVES.md](../PRIMITIVES.md) · [architecture.md](./architecture.md) · [security-model.md](./security-model.md) · [mind-meld.md](./mind-meld.md) · `research/topics/` 01, 03, 04, 05, 06, 07, 09, 13, 17, 21, 24, 25, 26, 27, 29. The Home Assistant, GitHub, crates.io, WASI/Rust and Cloudflare sources marked † were re-read by the review on 2026-12-01; the rest are as verified by the originating research track.

### 8.1 Home Assistant: analytics, releases, product documentation

| Ref | URL | Used for |
|---|---|---|
| S1 † | https://analytics.home-assistant.io/current_data.json | Installs, per-integration counts, recorder engines, energy |
| S2 | https://analytics.home-assistant.io/custom_integrations.json | 7,489 custom domains; legacy HACS count |
| S3 | https://contributors.home-assistant.io/data/guides/public-data/ | Opt-in sample caveat |
| S4 † | https://www.home-assistant.io/integrations/marketplace/ | Marketplace scope, warning, "58.1%", rate limits, downgrade guidance |
| S5 † | https://contributors.home-assistant.io/blog/2026/12/01/new-integrations-go-to-the-marketplace/ | Core freeze; discovery gap |
| S6 | https://www.home-assistant.io/blog/2026/11/04/release-202611/ | 2026.11 features; Marketplace ships |
| S7 | https://www.home-assistant.io/blog/2026/10/07/release-202610/ | No Marketplace mention |
| S8 | https://www.home-assistant.io/blog/2026/09/02/release-20269/ | No Marketplace mention |
| S9 † | https://github.com/home-assistant/core/pull/183502 (diff: https://github.com/home-assistant/core/pull/183502/files) | Marketplace PR: dates, size, "no signatures or checksums" |
| S10 | https://www.home-assistant.io/integrations/mcp_server/ | HA as MCP server |
| S11 | https://www.home-assistant.io/integrations/mcp/ | HA as MCP client |
| S12 | https://www.home-assistant.io/integrations/backup/ | Backup actions |
| S13 | https://www.home-assistant.io/blog/2025/01/03/release-20251/ | Encrypted backups by default |
| S14 | https://developers.home-assistant.io/docs/operating-system/update-system/ | RAUC, two boot slots |
| S15 | https://developers.home-assistant.io/docs/operating-system/partition/ | A/B slots, data partition |
| S16 | https://www.home-assistant.io/docs/energy/ | Energy model |
| S17 | https://www.home-assistant.io/docs/energy/electricity-grid/ | Tariffs, meters |
| S18 | https://www.home-assistant.io/docs/dashboards/ | Dashboards |
| S19 | https://www.home-assistant.io/voice_control/ | Assist |
| S20 | https://www.home-assistant.io/integrations/wyoming/ | Wyoming |
| S21 | https://www.home-assistant.io/voice-pe/ | Voice Preview Edition |
| S22 | https://www.home-assistant.io/integrations/homekit/ | HomeKit Bridge |
| S23 | https://www.home-assistant.io/integrations/homekit_controller/ | HomeKit Device |
| S24 | https://www.home-assistant.io/integrations/matter/ | Separate Matter Server |
| S25 | https://www.home-assistant.io/integrations/thread/ | Thread / border router |
| S26 | https://www.home-assistant.io/integrations/zha/ | ZHA on zigpy |
| S27 | https://www.home-assistant.io/integrations/zwave_js/ | Z-Wave JS server |
| S28 | https://www.home-assistant.io/integrations/mqtt/ | MQTT client, discovery, availability |
| S29 | https://esphome.io/components/api.html | ESPHome native API |
| S30 | https://www.home-assistant.io/integrations/onvif/ | ONVIF |
| S31 | https://www.home-assistant.io/integrations/stream/ | LL-HLS stream |
| S32 | https://www.home-assistant.io/integrations/go2rtc/ | go2rtc |
| S33 | https://www.home-assistant.io/integrations/recorder/ | Recorder retention, engines |
| S34 | https://contributors.home-assistant.io/architecture/core/registries/ | Registries |
| S35 | https://contributors.home-assistant.io/architecture/core/history/ | History/statistics architecture |
| S36 | https://www.home-assistant.io/docs/automation/ | Automations |
| S37 | https://www.home-assistant.io/docs/scripts/ | Scripts |
| S38 | https://www.home-assistant.io/docs/blueprint/ | Blueprints |
| S39 | https://www.home-assistant.io/integrations/mobile_app/ | Companion registration |
| S40 | https://companion.home-assistant.io/docs/notifications/actionable-notifications/ | Actionable notifications |
| S41 | https://companion.home-assistant.io/docs/carplay/ | CarPlay |
| S42 | https://companion.home-assistant.io/docs/android-auto/ | Android Auto |
| S43 | https://contributors.home-assistant.io/core/integrations/config-entries/ | Config entries |
| S44 | https://contributors.home-assistant.io/core/quality-scale/rules/ | Quality scale |
| S45 | https://www.home-assistant.io/integrations/data.json | 1,453 integration pages |
| S46 | https://raw.githubusercontent.com/home-assistant/core/dev/homeassistant/generated/integrations.json | 1,451 index entries |
| S47 | https://www.home-assistant.io/integrations/assist_satellite/ | Assist satellite |
| S48 | https://www.home-assistant.io/integrations/conversation/ | Conversation agents |
| S49 | https://www.home-assistant.io/integrations/llm/ | LLM API |
| S50 | https://www.home-assistant.io/integrations/cloud/ | Home Assistant Cloud |
| S51 | https://developer.apple.com/homekit/ | HomeKit (Apple) |
| S52 | https://csa-iot.org/all-solutions/matter/ | Matter (CSA) |
| S53 | https://www.onvif.org/ | ONVIF |
| S54 | https://z-wavealliance.org/ | Z-Wave Alliance |

### 8.2 Marketplace, HACS and supply-chain standards

| Ref | URL | Used for |
|---|---|---|
| S55 | https://contributors.home-assistant.io/marketplace/ | Contributor hub |
| S56 | https://contributors.home-assistant.io/marketplace/how-it-works/ | How the Marketplace works |
| S57 | https://contributors.home-assistant.io/marketplace/guides/integrations/ | Publishing a custom integration |
| S58 | https://contributors.home-assistant.io/marketplace/guides/releases/ | Releases and updates |
| S59 | https://contributors.home-assistant.io/marketplace/guides/catalog/ | Getting into the catalog |
| S60 | https://contributors.home-assistant.io/marketplace/reference/hacs-json/ | `hacs.json` reference |
| S61 | https://contributors.home-assistant.io/marketplace/reference/repository-structure/ | Repository structure |
| S62 | https://contributors.home-assistant.io/marketplace/reference/validation/ | Validation checks |
| S63 | https://contributors.home-assistant.io/core/integrations/manifest/ | Manifest reference |
| S64 | https://contributors.home-assistant.io/security/how-it-works/ | "Python in the same process as Core" |
| S65 | https://www.home-assistant.io/faq/problems-with-dependencies | Dependency FAQ |
| S66 | https://github.com/home-assistant/core/blob/dev/homeassistant/components/marketplace/const.py | Limits, catalog repo |
| S67 | https://github.com/home-assistant/core/blob/dev/homeassistant/components/marketplace/utils/validate.py | `hacs.json` read set |
| S68 | https://github.com/home-assistant/core/blob/dev/homeassistant/components/marketplace/profiles.py | Download profiles, mirrors |
| S69 | https://github.com/home-assistant/core/blob/dev/homeassistant/components/marketplace/base.py | 6 h / 48 h intervals |
| S70 | https://github.com/home-assistant/core/blob/dev/homeassistant/components/marketplace/critical.py | Critical-repo handling |
| S71 | https://github.com/home-assistant/core/blob/dev/homeassistant/generated/zeroconf.py | Build-time discovery table |
| S72 | https://github.com/home-assistant/core/blob/dev/script/hassfest/zeroconf.py | Generator over Core integrations |
| S73 | https://github.com/hacs/default | Catalog repository, PR queue |
| S74 | https://hacs.xyz/docs/publish/start/ | HACS publishing requirements |
| S75 | https://hacs.xyz/docs/publish/include/ | Default-repository review checks |
| S76 † | https://data-v2.hacs.xyz/integration/data.json (also `/plugin/`, `/theme/`, `/template/`, `/critical/`, `/removed/data.json`) | Catalog sizes and entry counts |
| S77 | https://theupdateframework.github.io/specification/latest/ | TUF |
| S78 | https://docs.sigstore.dev/cosign/signing/overview/ and https://docs.sigstore.dev/about/bundle/ | Sigstore keyless, bundle |
| S79 | https://slsa.dev/spec/v1.0/levels and https://in-toto.io/ | SLSA, in-toto |
| S80 | https://reproducible-builds.org/docs/ and https://reproducible-builds.org/specs/source-date-epoch/ | Reproducible builds |
| S81 | https://docs.wasmtime.dev/security.html | Wasmtime security |
| S82 | https://handbook.buildwithmatter.com/how-it-works/attestation/ | Matter device attestation |
| S83 | https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api | GitHub rate limits |

### 8.3 HomeKit Accessory Protocol and cryptography

| Ref | URL | Used for |
|---|---|---|
| S84 | https://forum.iobroker.net/assets/uploads/files/1634848447889-apple-spezifikation-homekit.pdf | HAP Non-Commercial R2 (third-party hosted copy): structure, JSON shape |
| S85 | https://developer.apple.com/homekit/specification/ | Apple specification landing page |
| S86 | https://developer.apple.com/accessories/ | MFi programme |
| S87 | https://github.com/apple/HomeKitADK | Apple ADK (archived reference implementation) |
| S88 | https://github.com/apple/HomeKitADK/blob/master/HAP/HAPIPServiceDiscovery.c | Nine TXT keys, `s#`, `sh` registration |
| S89 | https://github.com/apple/HomeKitADK/blob/master/HAP/HAPPairing.h | TLV types, methods, errors, flags |
| S90 † | https://github.com/apple/HomeKitADK/blob/master/HAP/HAPPairingPairSetup.c | 100-attempt limit, HKDF strings, nonces, minimal `B` |
| S91 | https://github.com/apple/HomeKitADK/blob/master/HAP/HAPAccessorySetup.c | Setup code grammar, payload packing, setup hash |
| S92 | https://github.com/apple/HomeKitADK/blob/master/HAP/HAPCharacteristicTypes.h | Pairing feature flags |
| S93 † | https://github.com/apple/HomeKitADK/blob/master/HAP/HAPServiceTypes.c | Service type IDs |
| S94 † | https://github.com/apple/HomeKitADK/blob/master/HAP/HAPIPAccessoryServer.c | HAP status codes, 470, timed-write rule |
| S95 | https://www.rfc-editor.org/rfc/rfc5054.txt | SRP 3072-bit group, PAD |
| S96 | https://www.rfc-editor.org/rfc/rfc8439.txt | ChaCha20-Poly1305 |
| S97 | https://github.com/homebridge/HAP-NodeJS/blob/master/src/lib/Accessory.ts | Category table |
| S98 | https://github.com/homebridge/HAP-NodeJS/blob/latest/src/lib/HAPServer.ts | Status enum, `/prepare`, 204/207 selection, event batching, key directions |
| S99 | https://developers.homebridge.io/hap-nodejs/enums/Categories.html | Categories, status flags |
| S100 | https://github.com/WebThingsIO/api/issues/110 | Quoted discovery tables (older edition numbering) |
| S101 | https://github.com/HomeSpan/HomeSpan/blob/master/docs/QRCodes.md | `X-HM://` payload layout |
| S102 | https://docs.barcoder.ai/docs/standards/homekit-setup-code | Payload table, setup hash derivation |
| S103 | https://openairplay.github.io/airplay-spec/pairing/hkp.html | Record framing, key direction, counter nonce |
| S104 | https://github.com/brutella/hap/blob/master/pair-setup.go | M1–M6 shapes (independent implementation) |
| S105 † | https://crates.io/api/v1/crates/chacha20poly1305 (same endpoint per crate named in §4.9 and §5) | Crate versions, licences, dates |
| S106 | https://github.com/ewilken/hap-rs | Dormant Rust accessory framework |
| S107 | https://github.com/iwanders/micro_hap | BLE-only `no_std` HAP |
| S108 | https://github.com/phunapps/hap-rust | 2026 pre-release HAP crate family |
| S109 | https://docs.rs/hap-transport/latest/hap_transport/http.rs.html and https://docs.rs/hap-crypto/latest/hap_crypto/pair_verify.rs.html | `EVENT/1.0` demux, key semantics (corroboration only) |
| S110 | https://github.com/ikalchev/HAP-python/blob/dev/pyhap/const.py | Category and status constants (corroboration) |
| S111 | https://developers.homebridge.io/hap-nodejs/enums/HAPStatus.html | Status enum |
| S112 | https://community.openhab.org/t/limit-of-devices-in-homekit/124639 | 150-accessory bridge limit; field reports |
| S113 | https://github.com/HomeSpan/HomeSpan/blob/master/README.md | R2 no longer distributed by Apple |
| S114 | https://github.com/Bouke/HAP/blob/master/Sources/HAP/Server/Device.swift | Bridge model and restrictions (corroboration) |
| S159 | https://www.rfc-editor.org/rfc/rfc5869 | HKDF |
| S160 | https://www.rfc-editor.org/rfc/rfc8032 | Ed25519 |
| S161 | https://www.rfc-editor.org/rfc/rfc7748 | X25519 |
| S162 † | https://github.com/homebridge/HAP-NodeJS/blob/latest/src/lib/definitions/ServiceDefinitions.ts | Service type IDs (Fan, Fan v2, Speaker and others) |

### 8.4 WebAssembly, Rust targets and hosting platforms

| Ref | URL | Used for |
|---|---|---|
| S115 | https://blog.rust-lang.org/2024/11/26/wasip2-tier-2/ | `wasm32-wasip2` Tier 2 |
| S116 | https://doc.rust-lang.org/rustc/platform-support/wasm32-wasip2.html | Target facts |
| S117 | https://doc.rust-lang.org/stable/rustc/platform-support.html | Tier table |
| S118 † | https://doc.rust-lang.org/rustc/platform-support/wasm32-wasip3.html | `wasm32-wasip3` Tier 2 |
| S119 | https://bytecodealliance.org/articles/WASI-0.3 | WASI 0.3 ratification |
| S120 † | https://wasi.dev/releases | 0.3 current; 0.2 superseded |
| S121 | https://github.com/WebAssembly/WASI/blob/main/docs/Release.md | Release train |
| S122 | https://component-model.bytecodealliance.org/design/migrating-to-p3.html | Tooling minimums |
| S123 | https://github.com/bytecodealliance/wac | WAC composition |
| S124 | https://github.com/bytecodealliance/wac/issues/211 | `wac plug` determinism issue |
| S125 | https://component-model.bytecodealliance.org/composing-and-distributing/composing.html | Composition semantics |
| S126 | https://github.com/firecracker-microvm/firecracker/blob/main/SPECIFICATION.md | Firecracker performance specification |
| S127 | https://github.com/firecracker-microvm/firecracker/blob/main/FAQ.md | Device model |
| S128 | https://github.com/firecracker-microvm/firecracker/blob/HEAD/docs/prod-host-setup.md | Jailer, seccomp |
| S129 | https://robulka.com/firecracker/ | Third-party analysis: filters, vsock, snapshots |
| S130 | https://developers.cloudflare.com/durable-objects/platform/limits/ | Durable Object limits |
| S131 | https://developers.cloudflare.com/durable-objects/platform/pricing/ | Pricing |
| S132 † | https://developers.cloudflare.com/workers/platform/limits/ | Workers limits |
| S133 | https://developers.cloudflare.com/changelog/post/2025-04-07-sqlite-in-durable-objects-ga/ | SQLite in Durable Objects |
| S134 | https://developers.cloudflare.com/durable-objects/best-practices/websockets/ | WebSocket hibernation |
| S135 | https://developers.cloudflare.com/changelog/post/2025-12-12-durable-objects-sqlite-storage-billing/ | Storage billing date |
| S136 | https://github.com/cloudflare/workers-rs | `worker` crate constraints |
| S137 | https://developer.apple.com/documentation/virtualization/vzusbcontroller | USB controller API |
| S138 | https://developer.apple.com/videos/play/wwdc2026/224/ | Accessory Access, USB passthrough |
| S139 | https://developer.apple.com/documentation/virtualization/running-macos-in-a-virtual-machine-on-apple-silicon | USB configuration flow |
| S140 | https://github.com/Code-Hex/vz/blob/main/virtualization_15.h | macOS 15 API surface |
| S141 | https://docs.rs/crate/getrandom/0.3.4/source/CHANGELOG.md | `getrandom` 0.3.4 `wasm_js` |
| S142 | https://github.com/rust-random/getrandom/issues/671 | Backend selection guidance |
| S143 | https://www.freedesktop.org/software/systemd/man/latest/systemd-sysupdate.html | A/B updates; experimental status |
| S144 | https://www.freedesktop.org/software/systemd/man/latest/systemd-repart.html | Partition creation |
| S145 | https://github.com/proxmox/pve-docs/blob/61d851ce/qm.1-synopsis.adoc | `qm` disk import |
| S146 | https://forum.proxmox.com/threads/pve9-create-a-vm-template-for-a-debian-trixie-server-with-cloud-init.170206/ | cloud-init template flow |
| S147 | https://github.com/home-assistant/operating-system | Home Assistant OS composition |
| S148 | https://smlight.tech/product/slzb-06m | SLZB-06M specification |
| S149 | https://smartlight.me/smart-home-devices/zigbee-devices/slzb-06m-zigbee-adapter | Price |
| S150 | https://www.tindie.com/products/smartlightme/smlight-slzb-06m-zigbee-ethernet-poe-usb-wifi-adap/ | Price |
| S151 | https://www.dfrobot.com/product-2693.html | ESP32-C6 DevKitM-1 |
| S152 | https://www.olimex.com/Products/IoT/ESP32-C6/ESP32-C6-DevKit-Lipo/open-source-hardware | ESP32-C6 board |
| S153 | https://www.rfc-editor.org/rfc/rfc2217 | COM-port control over Telnet (reference shape) |
| S154 | https://rauc.io/ | RAUC |
| S155 | https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html | Sandboxing directives |
| S156 | https://github.com/systemd/mkosi | Image builder |
| S157 | https://www.lesalexiens.fr/actualites/test-smlight-slzb-06m-coordinateur-zigbee-thread-matter-ultime-home-assistant/ | Third-party review, EU price |
| S158 | https://github.com/bytecodealliance/wasmtime/releases/tag/v51.0.0 | Latest Wasmtime release noted in topic 17 |

