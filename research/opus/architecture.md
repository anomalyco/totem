# Totem: a Rust "connect anything" home platform where everything is a plugin

Architecture proposal, 2026-12-01. "Totem" is a working name.

Research inputs: Home Assistant developer docs and the `home-assistant/core` repo (Dec 2026), prior-art docs, and the OpenCode repo at [anomalyco/opencode](https://github.com/anomalyco/opencode) (commit `ee368d2`, 2026-11-05). All sources are listed in [Sources](#17-sources). OpenCode paths are relative to the repo root. The 10 Mermaid diagrams are also rendered to SVG in `diagrams/` (`01-system-context.svg` … `10-zigbee-pairing.svg`), each validated with `@mermaid-js/mermaid-cli`.

## Contents

1. [Executive summary](#1-executive-summary)
2. [Architecture at a glance](#2-architecture-at-a-glance)
3. [Home Assistant: what it does, what works, what hurts](#3-home-assistant-research-findings-and-pain-points)
4. [Prior art](#4-prior-art-comparison)
5. [OpenCode patterns and how Totem reuses them](#5-opencode-patterns-and-how-each-maps-onto-totem)
6. [Core primitives and data model](#6-core-primitives-and-data-model)
7. [Plugin model and contract](#7-plugin-model-and-contract)
8. [Home Assistant compatibility bridge](#8-home-assistant-compatibility-bridge)
9. [API, MCP, CLI, Code Mode and client extensibility](#9-api-mcp-cli-code-mode-and-client-extensibility)
10. [Security and permissions](#10-security-and-permissions)
11. [Persistence and history](#11-persistence-and-history)
12. [Automation engine (a plugin)](#12-automation-engine-a-plugin)
13. [Deployment topologies](#13-deployment-topologies)
14. [Worked examples](#14-worked-examples)
15. [Risks and open questions](#15-risks-and-open-questions)
16. [Phased roadmap](#16-phased-roadmap)
17. [Sources](#17-sources)

## 1. Executive summary

- **The Rust core is a microkernel that does five things and nothing else.** `totemd` supervises plugins, holds the Thing graph, runs the message bus, routes every Action through one policy enforcement point (PEP), and validates payloads against registered schemas. Storage, auth, policy decisions, API front-ends, MCP, automations, discovery, transports, radio protocols, integrations and UI are all plugins. An in-box plugin is an ordinary plugin that ships in the box and uses the same contract as third-party ones.
- **Seven primitives model everything.** Things expose versioned **Interfaces** made of four kinds of **Members**: Property, Event, Action and Stream. Things are linked by typed **Relations**. Security adds **Principal**, **Grant** and **Secret**. Plugins, automations, users, agents and edge nodes are Things too, so one mechanism handles discovery, permissions and audit for devices and for the system itself. A bulb, a car, a bank feed, an LLM and a person differ only in which Interfaces they implement.
- **Interfaces are open and come from schema packages, not from the core.** Names carry their major version (`light.dimmable@1`). They map onto Matter clusters and HA domains/device classes, and "lens" plugins translate between majors so old automations keep working.
- **Plugins run in three tiers behind one contract.** Tier 0 is static Rust compiled into the binary (in-box only). Tier 1 is WASM components (wasmtime, WIT, WASI 0.3 native async), the default for third parties. Tier 2 is out-of-process over a wire protocol, in any language, locally or on an edge node. Rust dylibs (`abi_stable`) are rejected for distribution.
- **One schema generates every surface.** The core API is defined once and generates REST + WebSocket/SSE (OpenAPI/AsyncAPI), MCP tools, the CLI, Code Mode namespaces, SDKs (Rust, TypeScript, Python, Swift, Kotlin) and an in-process embedded host. This is OpenCode's schema → protocol → server → generated-client pipeline ported to Rust.
- **Agents are first-class.** MCP and Code Mode are plugins over the same operation table as REST. Every agent is a Principal with Grants, rules evaluate to ask/allow/deny, and Interface members carry risk classes. Agents can discover, act, subscribe and author automations and plugins through propose → simulate → approve, and a hash-chained audit log records it all.
- **Home Assistant compatibility comes from two plugins.** `ha-link` mirrors an existing HA instance over its WebSocket API. `ha-host` runs unmodified HA core and integrations headless in sandboxed Python worker pools split by dependency closure, with a bridge integration translating states, actions, config flows and discovery. A generic passthrough Interface means no HA entity is dropped.
- **Persistence is event-sourced into a storage plugin.** The graph, grants and config are durable per-aggregate events (SQLite by default). A recorder/statistics plugin keeps samples using retention hints from the Interface (HA's `state_class`, generalised), and the kernel keeps a last-value cache.
- **Topologies:** one box; a hub with edge nodes (same binary, federated over QUIC + mTLS, local-first, one authority per Thing); and an optional end-to-end encrypted cloud relay or cloud-hosted core.
- **Roadmap: 18 months in 4 phases.** The first useful milestone (about 3 months) controls MQTT/Zigbee2MQTT/ESPHome devices natively and mirrors an existing HA instance through `ha-link`.

## 2. Architecture at a glance

Diagram 1, system context:

```mermaid
flowchart LR
  subgraph People["People and agents"]
    U["Residents<br/>web, desktop, mobile, TV, watch"]
    AG["AI agents<br/>MCP clients, local LLMs"]
    DEV["Developers, scripts, CLI"]
  end
  subgraph Front["API front-end plugins"]
    HTTP["api.http<br/>REST + WebSocket/SSE"]
    MCPP["api.mcp<br/>MCP server"]
    CMJ["codemode.js<br/>sandboxed scripts"]
  end
  subgraph Core["totemd"]
    K["Kernel<br/>supervisor, graph, bus,<br/>invoker + PEP, schema registry"]
  end
  subgraph Plugins["Plugins: in-box and installed"]
    SYS["storage, auth, policy, vault,<br/>recorder, automation, discovery"]
    ZB["zigbee, zwave, matter, thread"]
    CAR["vehicle clouds, OBD-II"]
    SVC["calendar, bank feed, weather"]
    LLMP["llm providers"]
    HAB["ha-link and ha-host"]
  end
  subgraph World["Outside world"]
    RAD["Radios: Zigbee, Thread, Z-Wave, BLE"]
    LAN["LAN: ESPHome, MQTT, IP devices"]
    CLOUD["Cloud APIs"]
    HA["Existing Home Assistant"]
  end
  U --> HTTP
  AG --> MCPP
  DEV --> HTTP
  DEV --> CMJ
  HTTP --> K
  MCPP --> K
  CMJ --> K
  K <--> SYS
  K <--> ZB
  K <--> CAR
  K <--> SVC
  K <--> LLMP
  K <--> HAB
  ZB --> RAD
  CAR --> CLOUD
  SVC --> CLOUD
  LLMP --> CLOUD
  HAB --> HA
  HAB --> LAN
```

Diagram 2, kernel internals. Kernel code is everything inside the dashed box. Every box outside it is a plugin, including the policy decision point, storage and the API front-ends.

```mermaid
flowchart TB
  subgraph Kernel["totemd kernel (Rust, target under 15k LOC)"]
    direction TB
    BOOT["Boot loader<br/>reads boot.toml only"]
    SUP["Supervisor + linker<br/>generations, DAG, restart, hot reload"]
    REG["Schema registry<br/>Interfaces, relation kinds, events"]
    GRAPH["Graph<br/>Things, Interfaces, Relations,<br/>last-value cache"]
    BUS["Bus<br/>ordered fan-out, durable + ephemeral,<br/>exact or coalesced delivery"]
    INV["Invoker<br/>routing, deadlines, jobs"]
    PEP["PEP<br/>every read, write, invoke,<br/>subscribe and link is checked"]
    HOOK["Hook chain<br/>typed interceptors"]
    BOOT --> SUP
    SUP --> REG
    SUP --> GRAPH
    INV --> PEP
    PEP --> HOOK
    GRAPH --> BUS
    INV --> BUS
  end
  PDP["policy.rules plugin<br/>decides allow, ask, deny"]
  STORE["storage.sqlite plugin<br/>log, kv, blob"]
  RT["runtime.wasm and runtime.process plugins"]
  FE["api.http, api.mcp plugins"]
  DEVP["device and service plugins"]
  PEP -- "decide" --> PDP
  BUS -- "append durable events" --> STORE
  SUP -- "instantiate guests" --> RT
  FE -- "operations" --> INV
  INV -- "invoke" --> DEVP
  DEVP -- "report, emit, upsert" --> GRAPH
```

## 3. Home Assistant research findings and pain points

### 3.1 How HA works today

| Area | What HA does | Source |
|---|---|---|
| Process model | "Home Assistant Core is a single Python application." The event loop "runs everything, one piece at a time, on one thread". Core requires Python 3.14+, and config and action schemas are written with `probatio`. | [HA-arch] |
| Core | The `hass` object holds the **state machine** (current state of every entity), the **event bus** ("tells everyone what just happened"), the **action registry** (formerly the service registry) and the registries. When a lamp changes, its entity writes state, the state machine fires `state_changed`, and the frontend, recorder and automations react. "None of these parts know about each other." | [HA-arch] |
| Integrations | One folder per integration under `homeassistant/components/`. There were **1,603** directories on `dev` on 2026-12-01 (counted via the GitHub API; some are helpers or entity platforms, not vendor integrations). `manifest.json` declares `domain`, `dependencies`, `after_dependencies`, pip `requirements`, `iot_class`, `integration_type`, `quality_scale` and discovery matchers (zeroconf, SSDP, DHCP, USB, Bluetooth, HomeKit, MQTT). Custom integrations must also set `version`. | [HA-manifest], GitHub API |
| Config entries and flows | Config entries are UI-created, persisted configuration. Their lifecycle covers not loaded, setup in progress, loaded, setup error, **setup retry with increasing backoff**, migration error, and unload states, plus **subentries** (for example one auth entry with N weather locations). Config flows run on the generic data-entry-flow framework (form, create entry, abort), with discovery, reauth and reconfigure steps. | [HA-config-entries], [HA-data-entry-flow] |
| Entity model | An entity has a string-ish `state`, `extra_state_attributes`, `device_class` ("each domain specifies their own"), `supported_features` bit flags, `available` and `assumed_state`. Entities sit in a **domain** (light, sensor, climate…). The entity registry keys on (platform, integration, `unique_id`). | [HA-entity], [HA-entity-registry] |
| Devices and places | "A device belongs to a single config entry." `via_device_id` means connectivity (hub → child) and child devices mean composition. There are registries for entities, devices, areas, **floors, labels, categories**, and Repairs issues, stored as JSON in `.storage`. "The user's choices win": user overrides are kept next to what the integration reports. | [HA-device-registry], [HA-registries] |
| Data fetching | Push or poll. `DataUpdateCoordinator` runs one coordinated poll for many entities (`always_update=False` to skip unchanged data). | [HA-fetching] |
| History | The recorder runs on its own thread and writes every event and state in batches every 5 s to SQLite (MariaDB, MySQL and PostgreSQL are also supported). States are purged after 10 days. Statistics are kept at 5-minute resolution (short-term) and hourly (long-term, never purged) for sensors that have a `state_class`. | [HA-history], [HA-lts] |
| Automations | Trigger → condition → action, with scripts and **blueprints** (automations with blank inputs to fill in). | [HA-automation], [HA-blueprint] |
| APIs | The WebSocket at `/api/websocket` is "the main API": token auth, numbered command ids, `subscribe_events` (all events need admin), compressed `subscribe_entities` diffs (`a`, `c`, `r` keys), and `subscribe_trigger`. A REST API sits on the same port. | [HA-ws], [HA-rest] |
| Supervisor, OS, Apps | The Supervisor runs Core, updates and rolls back, takes backups, runs **Apps (formerly add-ons)** as Docker containers, and updates HA OS. Core and Supervised installs were deprecated in 2025.6 with support ending in 2025.12. | [HA-supervisor], [HA-addons], [HA-deprecate] |
| Custom integrations | The **Marketplace (formerly HACS)** installs one repo per integration into `custom_components/<domain>/`. Helpers used by custom integrations are deprecated for 12 months before removal. | [HA-marketplace], [HACS] |
| AI | The built-in Assist API exposes **intents** to LLMs. Integrations add LLM tools through an `llm.py` `async_get_tools` hook. The **MCP server** integration exposes "sets of AI tools" at `/api/mcp` (some are admin-only), and a separate **MCP client** integration gives conversation agents tools from other servers. | [HA-llm], [HA-mcp-server], [HA-mcp-client] |
| Radios | ZHA runs Zigbee in-process on the `zigpy` libraries. Matter is a WebSocket client of the separate **OHF Matter Server**, now also built on matter.js. Z-Wave goes through **zwave-js-server**, a WebSocket wrapper around Z-Wave JS. Thread pairs with an OTBR. Zigbee2MQTT publishes HA MQTT discovery. ESPHome uses a protobuf native API with Noise encryption, and ESPHome **Bluetooth proxies** feed HA's Bluetooth integration. | [ZHA], [MATTER-PY], [MATTER-JS], [ZWJS], [Z2M], [ESPH-API], [ESPH-BTP] |
| Quality | The **quality scale** has Bronze, Silver, Gold and Platinum tiers, made of named rules such as `test-before-setup`, `reauthentication-flow`, `entity-unavailable` and `parallel-updates`. Gold is required for "Works with Home Assistant" devices. | [HA-quality] |
| Scale | analytics.home-assistant.io shows about 745k opted-in installations, and HA estimates fewer than a quarter of users opt in. | [HA-analytics] |

### 3.2 What works and must be kept

1. **Decoupling through state + bus.** HA's own docs explain why a new integration works with every dashboard, automation and voice assistant on day one: integrations only write states and handle actions. Totem keeps this, with typed Interfaces in place of state strings.
2. **Declarative discovery matchers in the manifest.** The core can propose setup without loading the integration's code. Totem keeps them as manifest data.
3. **Config entry lifecycle with retry and backoff, plus reauth and reconfigure flows.** These are the HA rules that most reduce support load ([HA-quality]).
4. **"The user's choices win."** Reported data and user overlays are stored separately. Totem applies this to every Thing field.
5. **Statistics driven by state class.** Cheap long-term history that needs no configuration.
6. **Heavy protocol stacks in separate processes over WebSockets** (Z-Wave JS, Matter Server). HA has already proven the out-of-process tier works for the hardest protocols.
7. **A compressed entity-subscription API** for UIs: state-coalesced delivery rather than raw event replay.

### 3.3 Pain points (the reasons for a new core)

| # | Pain point | Evidence | Totem answer |
|---|---|---|---|
| P1 | **One process, one event-loop thread, one GIL.** A blocking or CPU-heavy integration stalls the whole home. HA added detection of blocking calls in the loop in 2024.7 because this kept happening. | [HA-arch], [HA-blocking] | Rust kernel on a multi-threaded runtime. Third-party code is isolated per plugin (WASM instance or process), so a slow plugin only slows itself. |
| P2 | **All integrations in-tree and released monthly together.** That is 1.6k directories, core-team review as the bottleneck, and every vendor fix waiting for the monthly train. | GitHub count, [HA-manifest] | Nothing vendor-specific lives in the core repo. Plugins version independently against a stable kernel and Interface ABI. |
| P3 | **One shared Python environment.** "Almost all problems with dependencies come from custom integrations." Custom requirements broke again in 2026.4 (issue #171055). | [HA-deps], [HA-171055] | Each WASM component carries its own dependencies. Tier 2 processes get their own venv/node_modules. `ha-host` partitions HA integrations into workers by dependency closure. |
| P4 | **No isolation or permissions for integrations.** Custom code runs in-process with full privileges, and user roles are close to admin vs non-admin (for example, subscribing to all events needs admin). | [HA-ws], [HA-marketplace] | Capability-based grants for plugins (network hosts, serial ports, USB VID:PID, secrets) and fine-grained grants for users and agents. |
| P5 | **A closed set of domains and untyped state.** New device kinds need new core domains. Attributes are loosely typed dictionaries. Long-running jobs, streams, calendars and forecasts each got their own pattern (responses on actions, camera streams). A product is split into N entities and "a device belongs to a single config entry". | [HA-entity], [HA-device-registry] | Open, versioned Interfaces from schema packages; typed values with units and quality; Jobs and Streams as general mechanisms; multi-provider Things. |
| P6 | **Breaking-change churn.** There is a monthly release train, a 12-month deprecation window for custom-integration APIs, and whole install methods were deprecated (Core and Supervised in 2025). | [HA-marketplace], [HA-deprecate] | A semver'd kernel ABI and Interface majors with lens plugins. `ha-host` pins HA versions per worker. |
| P7 | **Agent support was added late.** Assist intents, an exposure model, `llm.py` tools and an MCP server that is itself an integration. | [HA-llm], [HA-mcp-server] | MCP, the CLI and Code Mode are generated from the core schema. Agents are Principals with grants, approvals and audit. |
| P8 | **Built for one machine.** Scaling out works through proxies (ESPHome Bluetooth proxies, remote Matter/Z-Wave servers), but there is no general multi-node core. | [ESPH-BTP], [MATTER-JS] | Hub + edge nodes with location-transparent plugins. |

## 4. Prior-art comparison

| System | Unit of extension | Runtime and isolation | Data model | Automation | What Totem takes |
|---|---|---|---|---|---|
| **Home Assistant** | Integration (Python package, in-tree or `custom_components`); Apps as Docker containers | In-process asyncio, no sandbox; Apps isolated by Docker under the Supervisor | Entity (domain, state, attributes, device_class), device, area/floor/label registries | YAML/UI automations, scripts, blueprints | Bus + state decoupling, discovery matchers, config-flow lifecycle, quality scale, statistics |
| **openHAB** | Binding (add-on bundle, Java/OSGi, Maven-built) | In-process JVM (OSGi/Karaf) | **Thing → Channel → Item via Link**. Bridges are Things that give access to other Things. Thing status lifecycle. | Rules (DSL, JS, Blockly) | Thing/Channel split ≈ Thing/Interface member; Bridge ≈ `via` relation; Items ≈ user-facing views over channels |
| **SmartThings Edge** | Lua driver on the hub; one driver serves many devices | Lua sandbox on the hub | **Capabilities** (attributes, commands) as the unified model | Routines, Rules API | Capability as a reusable interface; one plugin instance serving N Things |
| **Hubitat** | Groovy drivers and apps on the hub | Groovy on the hub, with an optional `singleThreaded` per driver | Capabilities, attributes (events), commands, fingerprints | Rule Machine apps | Drivers translate protocols into standard capabilities; fingerprints ≈ discovery matchers |
| **Homey** | App (Node.js or Python bundle) with drivers | Apps run on the hub (Node 22 on current firmware) | Devices with **capabilities** (`onoff`…) | Flow cards (when/and/then) that apps contribute | Plugins contribute automation trigger, condition and action types |
| **ioBroker** | Adapter (npm package + `io-package.json`) | One process per adapter instance, managed by js-controller | **Objects** (metadata) vs **states** (values) | JS/Blockly scripts | Process-per-adapter isolation; metadata/value split |
| **Node-RED** | Node (npm) | One Node.js process | Messages through flows | Visual flows | The automation engine is just a plugin, and engines can coexist |
| **Matter** | (Device standard, not a platform) | n/a | Node → Endpoint → **Cluster** (attributes, commands, events) + device types | n/a | Cluster ≈ Interface; Endpoint ≈ Interface instance; one ontology source |
| **wasmCloud** | Wasm components + capability providers linked over **wRPC** | Wasm sandbox + provider processes | WIT interfaces | n/a | The tier-1/tier-2 split, linking by interface, wRPC |
| **Rust efforts** | houseflow (GPL, small); **Domus** (2026, local-first hub with a Matter bridge); **HomeCmdr** (Rust server, adapters, Lua scripting, built-in MCP); **Moli OS** (agent-native Rust); **rs-matter** (no_std Matter stack) | Mostly in-process adapters | Bespoke device models | Lua/rules | Validates the demand for a Rust, agent-first core. None of them combines HA compatibility, sandboxed third-party plugins and a single-schema API/MCP/CLI. |

Sources: [OH-concepts], [OH-things], [ST-edge], [ST-caps], [HUB-dev], [HOMEY], [HOMEY-flow], [IOB], [NODERED], [MATTER-DM], [WRPC], [RUST-*].

## 5. OpenCode patterns and how each maps onto Totem

OpenCode V2 is a TypeScript/Effect codebase, but its structure is what Totem needs: a headless core, one schema-defined API, generated clients, and almost every feature delivered as a plugin. The table lists each pattern, where it lives, and the Rust equivalent.

### 5.1 Pattern map

| # | OpenCode pattern | Where (repo-relative) | Totem equivalent |
|---|---|---|---|
| O1 | **Directed package layers.** Schema → Core and Protocol → Server. Clients depend only on Schema + Protocol, never on Core or Server, and `sdk` composes them. | `AGENTS.md` (root), `packages/schema/AGENTS.md` | Crates `totem-schema` (wire types, no runtime) → `totem-protocol` (operation table, event manifest) → `totem-kernel`. Clients link only `totem-schema` + `totem-protocol`. `totem-embed` composes them. |
| O2 | **One authoritative API definition, everything else generated.** Groups are assembled in `makeApi`. `client/script/generate.ts` compiles it into Promise and Effect clients. `check:generated` fails CI on drift. | `packages/protocol/src/api.ts`, `packages/protocol/openapi.json`, `packages/client/script/generate.ts`, `packages/client/package.json` | `totem-protocol` emits OpenAPI 3.1, AsyncAPI, the MCP tool catalog, clap CLI specs, WIT for guest-side API access, and the TS/Python/Swift/Kotlin/Rust SDKs. CI runs a drift check. |
| O3 | **Browser-safe generated client** with no core dependency. | `packages/client/README.md` | `@totem/client` (TS, browser-safe) and `totem-client` (Rust, `no_std`-friendly core types). |
| O4 | **In-process SDK that runs the server router in memory**, with no listener. | `packages/sdk/README.md` | `totem-embed` hosts the kernel + operation dispatcher in-process, for tests, appliances and simulators. |
| O5 | **Plugins are `define({ id, effect | setup })` modules.** Setup registers hooks and returns cleanup. Options come from config. | `packages/plugin/src/README.md`, `packages/core/src/plugin/module.ts` (`Module` schema) | The `Plugin` trait / WIT `plugin` export: `activate(host, config)` registers contributions, and everything is released when the activation scope closes. |
| O6 | **Transform + reload registries.** Domains (agent, tool, mcp, provider, skill…) are rebuilt by replaying ordered transforms. Registrations are scoped and disposable. | `packages/core/src/state.ts`, `packages/plugin/src/effect/README.md` | **Contribution registries** (Interfaces, relation kinds, setup flows, discovery matchers, UI bundles, automation node types, Code Mode namespaces) materialised from scoped registrations, with `reload` to re-run. |
| O7 | **Runtime hooks per domain**, run sequentially in registration order. Only `tool.execute.before` may fail (to reject a call). | `packages/core/src/plugin/hooks.ts` | The **hook chain** at fixed points (`invoke.before`/`after`, `report.before`, `thing.upsert`, `discovery.match`…). Hooks return typed decisions instead of mutating shared objects (see 5.2). |
| O8 | **Built-ins are ordinary plugins** loaded in `pre`/`post` order around installed packages. Config sources are plugins too (`ConfigMcpPlugin`, `ConfigPolicyPlugin`…). A small `guarded` set (policy) cannot be disabled. | `packages/core/src/plugin/internal.ts` (`pre`, `post`, `guarded` at line 309), `packages/core/src/config/plugin/*` | In-box plugins in a dependency DAG, not fixed pre/post lists. Config sources (files, UI database, MDM/household policy) are plugins. A **pinned** set (`policy.rules`, `vault.local`) cannot be removed but has no extra privilege. |
| O9 | **Supervisor with generations.** It resolves config operations (add/remove, wildcards), installs packages, activates the unchanged prefix, **keeps the last good revision** when a new one fails to load, and isolates failures with an error ref. | `packages/core/src/plugin/supervisor.ts`, `packages/core/src/plugin.ts` (`activate`, fallback restore) | The Totem supervisor: content-hash revisions, last-good fallback, failure isolation with `err_…` refs, a restart policy per tier, and an event on every inventory change. |
| O10 | **Hot reload** by watching plugin sources and hashing revisions, including GUI bundles. | `packages/core/src/plugin/module.ts` (`watch`, `revision`) | Dev-mode file watching for local plugins; a new revision → new generation, a hot-swapped WASM instance, and Things that keep their identity. |
| O11 | **One package, many surfaces.** Entrypoints `server`, `tui`, `rpc`, `gui-experimental` are recorded as `Features`. | `packages/plugin/src/host.ts` (`Entrypoints`), `packages/schema/src/plugin.ts` | A Totem package can ship a server part (component/process), UI parts (web component bundle, declarative cards), and agent parts (MCP prompts, Code Mode helpers, skills). |
| O12 | **Client plugins with registries** (commands, keybinds, panels) loaded from the server's plugin listing (`plugin.gui` endpoint plus a revision). | `packages/plugin/src/gui/registries.ts`, `packages/gui-plugins/src/*`, `packages/protocol/src/groups/plugin.ts` | Client-side panels, cards and commands delivered by server plugins and listed by the API, reloaded by revision hash (see 9.6). |
| O13 | **Plugin RPC reachable from clients** at `/api/rpc/:rpcID/:method`. | `packages/core/src/rpc.ts`, `packages/protocol/src/groups/rpc.ts` | Unnecessary as a separate thing: a plugin is a Thing, so its custom methods are Interface Actions reached through the normal invoke path, with grants applied. |
| O14 | **Event bus with two kinds of event.** Durable events have `aggregateID`, `seq`, `version` and `log(after, follow)` replay with a `Synced` watermark. Ephemeral events are live-only. Projectors build read models. | `packages/core/src/bus.ts` | The same split: durable graph/config/audit events per aggregate with seq, and ephemeral samples. Clients resume with `after=seq`. |
| O15 | **Public event feed** over SSE with a type filter, a bounded queue per subscriber, and overflow that fails the stream (the client resyncs). | `packages/server/src/event-feed.ts`, `packages/protocol/src/groups/event.ts` (`GET /api/event`) | `api.http` streams with filters. Delivery is **exact** (overflow fails the stream, resync via the log) or **coalesced** (latest value per channel, like HA's `subscribe_entities`). |
| O16 | **Layered config discovery.** System dir, macOS MDM managed preferences, global, explicit, project, `.claude` and `.agents` directories. | `packages/core/src/config/discovery.ts`, `packages/core/src/config/managed.ts` | Layers: appliance defaults → household policy (managed) → household config → per-user preferences → per-room/per-node overrides. Earlier managed layers win for policy. Later layers win for preferences. |
| O17 | **Admin policy statements** (`provider.use`, `tool.use`, `mcp.use`, `plugin.use`… allow/deny on wildcard resources) that installed plugins cannot override. | `packages/schema/src/config/policy.ts`, `packages/core/src/managed-policy.ts` | Household policy: `plugin.install`, `thing.invoke`, `interface.read`, `agent.connect`… evaluated before user grants (see 10.3). |
| O18 | **Permissions with allow/ask/deny rulesets.** The last match wins, the default is `ask`. Requests and replies go over the API. **`Unattended`** rules settle asks when nobody is present. | `packages/core/src/permission.ts`, `packages/protocol/src/groups/permission.ts` | The same evaluation model over graph selectors. Automations run with their approved Unattended grant set. |
| O19 | **Integrations with typed auth methods** (oauth, key, command, external, env) and a credential store. | `packages/core/src/integration.ts`, `packages/schema/src/integration.ts`, `packages/core/src/credential.ts` | **Connections** (HA config entries, generalised) with auth methods supplied by auth plugins and Secrets held by the vault plugin. |
| O20 | **Server-driven forms** with conditional fields (`when`), used for auth and elicitation. | `packages/schema/src/form.ts` | **Setup flows** (HA config flows, generalised) render the same way in every client and as MCP elicitations. |
| O21 | **MCP client pool** with per-server defaults, including turning Code Mode off for servers that are already Code Mode. | `packages/core/src/mcp/*`, `packages/core/src/plugin/mcp-codemode-defaults.ts` | An `mcp.client` plugin imports external MCP servers as Things whose Interfaces are tools, so LLM Things and automations can use them. |
| O22 | **Clients can provide tools to the server.** The client opens a WebSocket and answers MCP JSON-RPC, so the server acts as the MCP client. | `packages/client/src/mcp.ts` (`connectClientMcp`) | **Clients as edge providers.** The phone app registers its sensors, notification target and camera as Things over the same API (HA's `mobile_app`, generalised). |
| O23 | **Code Mode.** A small pure interpreter where programs reach the world only through host tools, with limits and `before`/`after` hooks for authorization, plus catalog summarisation under a token budget. | `packages/codemode/README.md`, `packages/core/src/codemode/catalog.ts` | The `codemode.js` plugin. Namespaces are generated from Interfaces (`things.kitchen.light.set_level(…)`) and every call passes through the PEP. |
| O24 | **The CLI calls any operation by `operationId`** resolved from OpenAPI, or by raw method + path. | `packages/cli/src/commands/handlers/api.ts` | `totem api <operationId> key=value` for free, plus generated ergonomic commands. |
| O25 | **Agent protocol adapters** (ACP) in the CLI. | `packages/cli/src/acp/*` | Agent-protocol front-ends are plugins (MCP first; others later). |
| O26 | **Short-lived pairing codes** for remote clients. | `packages/server/src/pairing.ts` | Pairing for clients, edge nodes and agents (QR code + 5-minute code → mTLS cert or token). |
| O27 | **Runtime profiles.** The same core boots inside a Cloudflare Durable Object, with local-only services stubbed. | `packages/server/src/workerd.ts` | Profiles `appliance`, `node`, `cloud` and `embed` choose different in-box plugin sets. The kernel is identical. |
| O28 | **Schedules** (in/at/every/cron + IANA tz) as a first-class schema. | `packages/schema/src/schedule.ts` | The `time.schedule` Interface on the `time` plugin. Automations use it as a trigger. |
| O29 | **Location-scoped service graph.** Services are instantiated per directory/workspace. | `packages/schema/src/location.ts`, `makeLocationNode` uses in `packages/core/src/*` | **Site scoping.** One kernel can host several Sites (home, cabin, office), each with its own graph, grants and plugin instances. |

### 5.2 What Totem deliberately does not copy

- **Privileged built-ins.** OpenCode's internal plugins receive core services directly (the `services` list in `packages/core/src/plugin/internal.ts`) while external plugins get a narrower context. In Totem, in-box plugins receive the same `Host` handle and grants as third-party plugins. Only the kernel is trusted.
- **A shared runtime instance.** OpenCode makes plugins share the host's `effect` module instance (`packages/plugin/README.md`). That suits trusted JS. Totem plugins share nothing but the contract.
- **Hooks that mutate shared objects.** OpenCode hooks mutate the event object in place for later hooks (`packages/core/src/plugin/hooks.ts`). That is fine in one trust domain and unsafe across sandboxes. Totem hooks return `Continue(patch) | Deny | Respond`, the kernel applies the patch, and each hook point requires its own grant.
- **A fixed set of extension domains.** OpenCode's transform domains are a closed list. In Totem, contribution kinds are Interfaces, so a plugin can define a new contribution point (for example the automation engine defines "trigger types" that other plugins implement).

## 6. Core primitives and data model

### 6.1 The primitives and why each one is needed

The test applied to each candidate: can it be expressed with the others without losing meaning? If yes, it is not a primitive.

| Primitive | Definition | Why it is primitive | What it replaces in HA |
|---|---|---|---|
| **Thing** | Anything with stable identity that can be addressed, related, granted and audited: a device, service, account, place, person, software agent, plugin, automation, node, or a virtual/computed value. | Identity can't be derived from anything else. | Device, config entry, area, floor, zone, person, user, helper, automation, script, add-on |
| **Interface** | A named, versioned contract (`name@major`) declaring Members, plus metadata: semantics, units, risk, retention, ontology mappings. Defined by schema packages, never by the core. | Behaviour has to be typed and shared across vendors. | Entity domain, device class, supported_features, the service schema of a domain |
| **Member** (4 kinds) | **Property**: an observable value with a last value and timestamp (`r`/`rw`). **Event**: a discrete occurrence, not retained as "state". **Action**: a request/response that may be long-running. **Stream**: continuous or bulk data negotiated out of band. | These four temporal semantics are distinct (retained value, one-shot occurrence, request/response, flow-controlled continuous data). Collapsing them caused HA's special cases (button and event entities, camera streams, service responses). | State + attributes, events, actions, camera/stream |
| **Relation** | A typed, directed edge `(from, kind, to, attrs)`. Kinds are registered like Interfaces. | Topology, place, ownership and composition are edges, not attributes. | `area_id`, `floor_id`, `via_device_id`, child devices, labels, person ↔ device tracker, groups |
| **Principal** | A Thing that can act: user, agent, plugin, automation, client, node. | Every write needs an accountable actor. | HA users, plus implicit integration/automation actors |
| **Grant** | `(principal, verb, selector, effect allow|ask|deny, conditions, expiry)`. | Authority can't be derived from the graph. | Admin flag, entity exposure for Assist |
| **Secret** | Opaque credential material held by a vault plugin and referenced by handle. | Must never travel as plain data. | Secrets inside config entry data, `secrets.yaml` |

Two other candidates were rejected as primitives:

- **Location** is the `geo.position@1` Interface plus **Place** Things (Home, Floor, Kitchen, Garage, a geofence) linked by `located_in`. That makes a phone, a car, a person and a parcel locatable the same way, and HA's zones become Places with a `geo.region@1` Interface.
- **Job** is an Action whose outcome is a new ephemeral Thing implementing `job@1` (`progress`, `status`, `cancel`). A 3D print, a car pre-conditioning, a firmware update and a long LLM generation all fit.

### 6.2 Generalising again: plugins are Things, services are Interfaces

The step that removes the last special case: **plugin-to-plugin services use the same mechanism as devices.** The storage plugin is a Thing implementing `storage.log@1`. The serial transport is a Thing implementing `transport.serial@1`, with one Stream per port. The policy plugin implements `policy.decide@1`. API front-ends implement `api.frontend@1`. Plugin lifecycle is `system.plugin@1` (`health` property, `reload`/`disable` actions).

Consequences:

- The kernel has **one** linking mechanism. "Plugin A requires `transport.serial@1`" is a graph query for Things implementing that Interface plus a Grant to invoke it. The hot path is not slowed: after the first resolve the invoker caches a direct binding (a trait object for Tier 0, a typed import for Tier 1, a multiplexed channel for Tier 2).
- Agents use the same discovery for "what can this home do" and "what is this system made of". `totem things ls --interface system.plugin@1` lists plugins. `--interface light.*` lists lights.
- Permissions and audit cover system changes for free: disabling a plugin is an Action on a Thing, checked and logged like unlocking a door.

### 6.3 Thing anatomy

```rust
// totem-schema (wire types; no runtime). Abbreviated.
pub struct Thing {
    pub id: ThingId,                      // ULID, never reused
    pub site: SiteId,
    pub kinds: BTreeSet<Kind>,            // open tags used as UI hints: device, service, place, person, account, software...
    pub aliases: BTreeSet<Alias>,         // external identity used for matching and merging:
                                          // "zigbee:ieee:00158d0001a2b3c4", "mac:..", "vin:..", "ha:entity:hue:abc", "matter:node:5"
    pub reported: Meta,                   // what providers say: name, manufacturer, model, firmware...
    pub overlay: Meta,                    // what users set. Overlay wins field by field ("the user's choices win")
    pub interfaces: Vec<InterfaceImpl>,
    pub authority: NodeId,                // which node owns the truth for this Thing (federation, 13.2)
    pub availability: Availability,       // online | offline | asleep | unknown (+ reason)
}

pub struct InterfaceImpl {
    pub interface: InterfaceRef,          // "light.dimmable@1" (minor version negotiated)
    pub instance: Option<InstanceName>,   // "outlet-2", "endpoint-3". Several instances map Matter endpoints
    pub provider: ThingId,                // the plugin Thing serving it. Different interfaces may have different providers
    pub features: BTreeSet<FeatureName>,  // optional members actually present
    pub constraints: Constraints,         // narrowed ranges, e.g. color temperature 2200..6500 K
}

pub struct Sample {                       // one value of one Property
    pub channel: ChannelRef,              // (thing, interface, instance, member)
    pub value: Value,                     // CBOR-backed dynamic value checked against the Interface type
    pub observed_at: Hlc,                 // hybrid logical clock (federation-safe ordering)
    pub source_at: Option<Timestamp>,     // device timestamp, if any
    pub quality: Quality,                 // good | stale | assumed | estimated | substituted
    pub cause: Cause,                     // who or what made it happen (audit and loop suppression)
}

pub struct Cause {                        // generalises HA's context(id, parent_id, user_id)
    pub id: CauseId,
    pub parent: Option<CauseId>,
    pub principal: ThingId,               // user, agent, automation, plugin, node
    pub on_behalf_of: Option<ThingId>,    // the human sponsor of an agent
    pub correlation: Option<String>,      // MCP request id, HTTP trace id...
}
```

### 6.4 Interfaces are data

Interfaces are written as small manifests whose types use **WIT type syntax** (records, variants, enums, flags, option, result, list, tuple). Members and metadata live in TOML. A schema package bundles related Interfaces and is published and versioned like a plugin. The kernel compiles each Interface into a canonical type representation and projects it to JSON Schema (MCP, forms), TypeScript/Python/Rust bindings (plugin authors) and docs.

```toml
# std-interfaces/light/dimmable.iface.toml
[interface]
name = "light.dimmable"
version = "1.2.0"                    # major in the name, minor additive
requires = ["power.switch@1"]        # composition
semantic = "light"
ontology = { matter = "0x0008/LevelControl", ha = "light#brightness", saref = "saref:LightSwitch" }

[property.level]
type = "u8"
unit = "percent"
range = [0, 100]
access = "rw"
retention = "state"                  # state | measurement | total | none (HA state_class, generalised)
coalesce = true                      # UIs may receive only the latest value

[action.set_level]
input = "record { level: u8, transition-ms: option<u32> }"
idempotent = true
risk = "none"                        # none | comfort | privacy | security | safety | financial

[action.step]
input = "record { delta: s8, transition-ms: option<u32> }"
idempotent = false
risk = "none"
```

```toml
# std-interfaces/lock/lock.iface.toml (excerpt)
[interface]
name = "lock"
version = "1.0.0"
semantic = "lock"
ontology = { matter = "0x0101/DoorLock", ha = "lock" }

[property.state]
type = "enum { locked, unlocked, jammed, locking, unlocking }"
retention = "state"

[action.unlock]
input = "record { code: option<secret-ref> }"
risk = "security"                    # agents get "ask" by default; household policy may forbid agents entirely

[event.tampered]
payload = "record { reason: string }"
```

**Governance.** A `std-interfaces` package ships in the box and is curated like HA's entity domains, but in its own repo with its own release cadence. Vendors may publish `vendor.*` Interfaces. If an Interface is used widely, it is promoted into std, and a **lens** plugin maps the vendor Interface onto the std one.

### 6.5 Relations

Relation kinds are registered like Interfaces. In-box kinds:

| Kind | Meaning | HA analogue |
|---|---|---|
| `located_in` | Thing is in a Place (rooms, floors and geofences are Places) | `area_id`, `floor_id`, zones |
| `part_of` | Composition of one product | child devices |
| `via` | Connectivity path (bulb via coordinator via host node) | `via_device_id` |
| `provided_by` | Interface implementation → plugin Thing (derived, read-only) | config entry ownership |
| `represents` | A phone represents a person, an account represents a household | person ↔ device_tracker |
| `owns, member_of, uses_secret, controls, tagged, depends_on` | ownership, groups/households, credential use, switch bindings, labels, plugin DAG | labels, groups, dependencies |

### 6.6 Diagram 3, data model

```mermaid
erDiagram
  SITE ||--o{ THING : "contains"
  THING ||--o{ INTERFACE_IMPL : "implements"
  INTERFACE ||--o{ INTERFACE_IMPL : "is implemented by"
  INTERFACE ||--|{ MEMBER : "declares"
  INTERFACE_IMPL }o--|| THING : "provided by plugin Thing"
  MEMBER ||--o{ SAMPLE : "property values"
  MEMBER ||--o{ OCCURRENCE : "event occurrences"
  MEMBER ||--o{ INVOCATION : "action calls"
  INVOCATION |o--o| THING : "may return a Job Thing"
  THING ||--o{ RELATION : "is source of"
  THING ||--o{ RELATION : "is target of"
  RELATION_KIND ||--o{ RELATION : "types"
  THING ||--o{ ALIAS : "known as"
  THING ||--o| PRINCIPAL_ROLE : "may act as"
  PRINCIPAL_ROLE ||--o{ GRANT : "holds"
  THING ||--o{ SECRET_REF : "uses"
  CAUSE ||--o{ SAMPLE : "explains"
  CAUSE ||--o{ INVOCATION : "explains"
  CAUSE }o--|| PRINCIPAL_ROLE : "attributed to"
  SITE {
    string id PK
    string name
  }
  THING {
    string id PK
    string kinds
    json reported
    json overlay
    string authority_node
    string availability
  }
  INTERFACE {
    string name PK
    string version
    string semantic
    string risk_default
  }
  MEMBER {
    string name PK
    string kind
    string type_wit
    string unit
    string retention
    string risk
  }
  INTERFACE_IMPL {
    string thing_id FK
    string interface FK
    string instance
    string provider_id FK
    json constraints
  }
  RELATION {
    string from_id FK
    string kind FK
    string to_id FK
    json attrs
  }
  RELATION_KIND {
    string name PK
    string cardinality
  }
  ALIAS {
    string scheme
    string value
  }
  SAMPLE {
    string channel
    bytes value_cbor
    string observed_hlc
    string quality
  }
  OCCURRENCE {
    string channel
    bytes payload_cbor
    string at_hlc
  }
  INVOCATION {
    string id PK
    string channel
    bytes input_cbor
    string outcome
  }
  PRINCIPAL_ROLE {
    string thing_id FK
    string type
  }
  GRANT {
    string principal FK
    string verb
    string selector
    string effect
    json conditions
  }
  SECRET_REF {
    string handle
    string vault_id
  }
  CAUSE {
    string id PK
    string parent
    string principal
    string on_behalf_of
  }
```

### 6.7 How HA concepts map

| HA concept | Totem concept |
|---|---|
| Config entry (+ subentries) | **Connection**: a Thing implementing `system.connection@1`, owned by a plugin Thing, with config + `uses_secret`. Subentries become child Connections. |
| Device | Thing (kinds ⊇ {device}) |
| Entity | Channel `(Thing, Interface instance, Member)`. HA `entity_id` is kept as an alias. |
| Domain | Interface family (`light.*`, `climate.*`) |
| `device_class`, `supported_features` | `semantic` annotation, `features` set |
| State + attributes | Typed Properties with units and quality |
| Action/service (incl. responses) | Action with typed input/output, or a Job Thing |
| Event entity, bus event | Event member, Occurrence |
| Area / floor / zone / label / category | Place Things + `located_in`; Tag Things + `tagged` |
| Person, device tracker | Person Thing + `represents` + `geo.position@1`; presence is a computed Property |
| Config flow, options flow, reauth | Setup flow (server-driven form), on the Connection Thing |
| DataUpdateCoordinator | A plugin-SDK helper (`Poller`), not a kernel concept |
| Recorder, statistics | `recorder` plugin with Interface `retention` hints |
| Automation, script, blueprint | Things implementing `automation.rule@1` / `automation.script@1`; blueprints are templates in a package |
| App (add-on) | Tier 2 process plugin (optionally containerised) |
| Marketplace / HACS | The Totem registry (OCI, signed) |
| Assist, conversation agent | `assist` plugin + LLM Things (`llm.chat@1`) |
| MCP server integration | `api.mcp` plugin, generated from the core schema |

### 6.8 One model, no special cases

| Thing | Interfaces (abridged) | Relations | Notes |
|---|---|---|---|
| Light bulb | `power.switch@1`, `light.dimmable@1`, `light.color@1`, `device.identify@1`, `firmware.update@1` | `via` coordinator, `located_in` Kitchen | Zigbee report → Samples |
| Zigbee stick | `zigbee.coordinator@1` (`permit_join`, `backup`, `channel`, `pan_id`), `device.identify@1` | `via` host node, `uses_stream` of `transport.serial@1` | The radio is a Thing, not plugin config |
| Car (Tesla/Rivian/Smartcar/OBD-II) | `vehicle.identity@1`, `geo.position@1`, `energy.battery@1`, `vehicle.charging@1`, `climate.cabin@1`, `lock@1`, `vehicle.odometer@1`, `diagnostics.obd@1` | `owned_by` Person, `via` cloud Connection and/or OBD dongle | Two providers, one Thing (VIN alias merge) |
| Phone | `geo.position@1`, `energy.battery@1`, `notify.target@1`, `presence.network@1`, Stream `camera` | `represents` Person | The client app is the provider (O22) |
| Calendar | `calendar.store@1` (`list_events(range)`, `create_event`, events `started/ended`, `next` property) | `owned_by` Person, `uses_secret` | Windowed data via Actions, not state |
| Bank feed | `ledger.account@1` (`balance: money`, event `transaction_posted`, `list_transactions`) | `owned_by` Household | Member risk `financial`, privacy retention, encrypted at rest |
| 3D printer | `printer.fdm@1` (temperatures), `job.queue@1` (`start(file) → Job`), `file.store@1`, Stream `camera` | `located_in` Workshop | Long-running prints are Job Things |
| Weather service | `weather.current@1`, `weather.forecast@1` (`get(kind, horizon)`) | `located_in` Home (Place) | One Connection serves N Places (HA subentries) |
| LLM | `llm.chat@1` (`generate → Stream tokens`, tool calls), `llm.embed@1`, `usage@1` | `uses_secret` | An LLM is a Thing like any other: grants, cost and audit apply |
| Robot (vacuum, arm, ROS 2) | `robot.mobile@1` (`go_to`, `dock`), `map.occupancy@1` Stream, `energy.battery@1`, `robot.manipulator@1` | `located_in`, `via` ROS bridge | `safety` risk on motion Actions |
| Person | `presence@1` (computed), `notify.target@1` (fan-out) | `owns` car, `represents` ← phone, `member_of` Household | Can also be a Principal if they have an account |

### 6.9 Addressing and queries

- Canonical address: `thing://<site>/<thing-id>/<interface>[#instance]/<member>`. A human path such as `home/kitchen/ceiling/light.dimmable/level` resolves through Place relations and names.
- **Selector language**, used by queries, subscriptions, grants and automation inputs:
  `interface:light.* in:place/kitchen -kind:virtual risk<=comfort`, `thing:01J…`, `alias:vin:5YJ3…`, `related(owns, person/alex)`. It compiles to a graph query in the kernel. Grants store selectors, not ID lists, so a new bulb in the kitchen inherits the kitchen grants.

## 7. Plugin model and contract

### 7.1 Package manifest

Every plugin, including in-box ones, ships a `totem-plugin.toml`. The kernel can read the whole manifest without running plugin code: discovery matchers, requested grants and contributions are all data. This is the same reason HA keeps discovery matchers in `manifest.json`.

```toml
[plugin]
id = "org.example.zigbee"            # reverse-DNS, unique in the registry
version = "2.3.1"
kernel = "^1.4"                      # kernel ABI (WIT world) requirement
tier = "wasm"                        # static | wasm | process
entry = "zigbee.wasm"                # component, or argv for process tier
license = "Apache-2.0"

[provides]
interfaces = ["zigbee.coordinator@1"]           # schema files shipped in the package
implements = ["power.switch@1", "light.*@1", "sensor.*@1", "cover.position@1"]
flows = ["setup"]                                # setup flow ids
ui = { cards = "ui/cards.json", panel = "ui/panel.js" }   # optional client parts (9.6)

[requires]
services = ["transport.serial@1", "storage.kv@1", "time.clock@1"]

[discovery]                                      # evaluated by discovery plugins, no plugin code runs
usb = [{ vid = "10c4", pid = "ea60", description = "*sonoff*" },
       { vid = "1a86", pid = "55d4" }]
zeroconf = ["_slzb-06._tcp.local."]

[grants]                                         # requested; the user approves at install, and any widening needs re-approval
"transport.serial" = { selector = "discovered-usb" }
"net.connect" = []                               # none: this plugin never touches the network
"storage.kv" = { namespace = "self", quota_mb = 64 }
"thing.upsert" = { kinds = ["device"] }
"limits" = { memory_mb = 96, cpu_share = 0.25 }
```

### 7.2 Contribution points and hook points

**Contributions** are scoped registrations. They disappear when the activation scope closes, as in OpenCode's `State.Registration`.

| Contribution | Declared in | Used by |
|---|---|---|
| Interface definitions, relation kinds, event kinds | manifest + host call | schema registry |
| Things, Interface implementations, Relations | host calls at runtime | graph |
| Setup flows (forms), repair flows | manifest + host call | clients, MCP elicitation |
| Discovery matchers, discovery sources | manifest / `discovery.source@1` | discovery plugin |
| Automation node types (trigger, condition, action kinds) | Interface `automation.node@1` | automation engines |
| Code Mode namespaces, MCP prompts, agent skills | manifest | `codemode.js`, `api.mcp` |
| UI cards, panels, commands | manifest | clients (9.6) |

**Hook points** are typed interceptors run in priority order. Each point needs its own Grant, because "see every invocation" is a powerful capability.

| Hook point | May return | Typical user |
|---|---|---|
| `invoke.before` | `Continue(patch?)`, `Deny(reason)`, `Respond(outcome)` | safety interlocks (no oven while away), rate limits, dry-run |
| `invoke.after` | `Continue` | notifications, metrics |
| `report.before` | `Continue(patch?)`, `Drop` | calibration, unit normalisation, de-bounce |
| `thing.upsert` | `Merge(into)`, `Continue` | cross-provider de-duplication (VIN, MAC, IEEE) |
| `discovery.match` | `Propose(flow)`, `Ignore` | integration selection |
| `policy.decide` | `Allow / Ask / Deny(reason)` | the PDP itself (`policy.rules`) |
| `api.request` | `Continue / Respond` | front-end middleware (auth plugins) |

### 7.3 Rust contract (Tier 0 static plugins; SDK for others)

```rust
// totem-kernel-api: the single trait every runtime adapts to.
use totem_schema::{ThingDecl, ThingId, Invocation, Outcome, InvokeError, Sample, EventDecl,
                    RelationDecl, InterfaceDef, Filter, Envelope, GraphQuery, QueryResult,
                    StreamRequest, StreamOffer, HookPoint, HookDecision, FlowStep, Value};

#[async_trait::async_trait]
pub trait Plugin: Send + Sync + 'static {
    /// One call per generation. Register contributions here. The config is already schema-validated.
    async fn activate(&self, host: Host, config: Value) -> Result<(), PluginError>;

    /// An invocation addressed to a Thing/Interface this plugin provides.
    /// Called only after the PEP has allowed it and the hook chain has run.
    async fn invoke(&self, call: Invocation) -> Result<Outcome, InvokeError>;

    /// Open a Stream member (camera, token stream, serial port, bulk export).
    async fn open(&self, _req: StreamRequest) -> Result<StreamOffer, InvokeError> {
        Err(InvokeError::Unsupported)
    }

    /// Advance a setup or repair flow this plugin owns (HA config flows, generalised).
    async fn flow(&self, _step: FlowStep) -> Result<FlowStep, PluginError> {
        Err(PluginError::Unsupported)
    }

    /// Release resources. The kernel drops every registration of this generation afterwards.
    async fn deactivate(&self, _reason: StopReason) {}
}

/// Capability handle given to a plugin. Every method is checked against the plugin's grants.
/// In-box plugins receive exactly this type too.
#[derive(Clone)]
pub struct Host { /* plugin identity, generation, kernel channels */ }

impl Host {
    pub fn define_interface(&self, def: InterfaceDef) -> Result<Registration, HostError>;
    pub fn upsert_thing(&self, decl: ThingDecl) -> Result<ThingId, HostError>;
    pub fn relate(&self, rel: RelationDecl) -> Result<Registration, HostError>;
    pub fn report(&self, thing: ThingId, samples: Vec<Sample>) -> Result<(), HostError>;
    pub fn emit(&self, thing: ThingId, event: EventDecl) -> Result<(), HostError>;
    pub async fn invoke(&self, call: Invocation) -> Result<Outcome, InvokeError>; // other Things, incl. services
    pub fn subscribe(&self, filter: Filter) -> Result<EnvelopeStream, HostError>;
    pub async fn query(&self, q: GraphQuery) -> Result<QueryResult, HostError>;
    pub fn hook(&self, point: HookPoint, prio: i16, h: Box<dyn Hook>) -> Result<Registration, HostError>;
    pub fn secret(&self, handle: &SecretRef) -> Result<SecretLease, HostError>;   // leased, audited, revocable
}

#[async_trait::async_trait]
pub trait Hook: Send + Sync {
    async fn call(&self, ctx: HookContext) -> HookDecision; // Continue(patch) | Deny | Respond | Merge | Drop
}

/// Optional SDK sugar: typed bindings generated from .iface.toml, so plugin authors write
///   impl light::Dimmable for MyBulb { async fn set_level(&self, t: ThingId, i: SetLevel) -> ... }
/// and the macro generates the dynamic invoke dispatch and report helpers.
pub mod sdk { pub use totem_sdk_macros::{interface, plugin}; pub struct Poller; /* coordinator-like helper */ }
```

### 7.4 WIT contract (Tier 1 components; also the Tier 2 wire schema)

WIT does not allow recursive types, so dynamic values (Property values, Action inputs/outputs) cross the boundary as **canonical CBOR** bytes, validated by the kernel against the Interface. Typed per-Interface bindings are generated on the guest side, so authors never handle raw CBOR.

```wit
package totem:kernel@1.4.0;

interface types {
  type thing-id = string;            // ULID
  type cbor = list<u8>;              // canonical CBOR; WIT has no recursive types

  record channel { thing: thing-id, %interface: string, instance: option<string>, member: string }
  enum quality { good, stale, assumed, estimated, substituted }
  record cause { id: string, parent: option<string>, principal: thing-id, on-behalf-of: option<thing-id> }
  record sample { channel: channel, value: cbor, source-at-ms: option<u64>, quality: quality }

  record invocation {
    id: string,
    target: channel,                  // member = action name
    input: cbor,
    cause: cause,
    deadline-ms: option<u64>,
  }
  variant outcome { done(cbor), job(thing-id) }
  variant invoke-error {
    denied(string), unavailable(string), invalid-input(string),
    timeout, unsupported, failed(string),
  }
  record envelope { seq: u64, hlc: string, kind: envelope-kind, channel: option<channel>, payload: cbor, cause: cause }
  enum envelope-kind { sample, occurrence, lifecycle, graph, audit }
  variant hook-decision { continue(option<cbor>), deny(string), respond(outcome), merge(thing-id), drop }
}

interface host {
  use types.{thing-id, cbor, sample, invocation, outcome, invoke-error, envelope};

  define-interface: func(iface-toml: string) -> result<_, string>;
  upsert-thing: func(decl: cbor) -> result<thing-id, string>;
  relate: func(src: thing-id, kind: string, dst: thing-id, attrs: cbor) -> result<_, string>;
  report: func(thing: thing-id, samples: list<sample>) -> result<_, string>;
  emit: func(thing: thing-id, event: string, payload: cbor) -> result<_, string>;
  invoke: async func(call: invocation) -> result<outcome, invoke-error>;
  subscribe: func(selector: string) -> result<stream<envelope>, string>;   // WASI 0.3 native streams
  query: async func(selector: string) -> result<cbor, string>;
  hook: func(point: string, priority: s16) -> result<_, string>;          // deliveries arrive via guest export
  secret-lease: func(handle: string) -> result<list<u8>, string>;
}

interface guest {
  use types.{cbor, invocation, outcome, invoke-error, hook-decision};

  activate: async func(config: cbor) -> result<_, string>;
  invoke: async func(call: invocation) -> result<outcome, invoke-error>;
  on-hook: async func(point: string, ctx: cbor) -> hook-decision;
  flow-step: async func(flow-id: string, input: cbor) -> result<cbor, string>;
  deactivate: async func();
}

/// A device integration that talks to hardware only through host-granted service Things.
world provider {
  import host;
  import wasi:clocks/monotonic-clock@0.3.0;
  import wasi:random/random@0.3.0;
  // No wasi:sockets, no wasi:filesystem unless granted. Serial ports, USB, BLE and HTTP are reached
  // by invoking service Things (transport.serial@1, net.http@1) through host.invoke and stream handles.
  export guest;
}
```

**Tier 2 wire protocol.** It uses the same `totem:kernel` world, encoded with **wRPC** (Bytecode Alliance's WIT-native, transport-agnostic RPC) over a Unix socket locally, or QUIC + mTLS / WebSocket for remote peers. Peer libraries (`totem-peer` for Python, TypeScript, Go and Rust) wrap it. If wRPC's maturity becomes a problem, the fallback is a framed CBOR-RPC with the same method set (see 15.2).

### 7.5 Runtime tiers

| Option | Isolation | Performance | Languages | Hot reload | Crash blast radius | Distribution | Verdict |
|---|---|---|---|---|---|---|---|
| **Rust dylib** (`libloading`, `abi_stable`) | None (same address space) | Best | Rust only, ABI-restricted types | Unloading is unsafe in practice (TLS destructors, leaked statics) | Whole core | One binary per target triple × compiler-ABI combination | **Rejected.** Rust has no stable ABI. `abi_stable` helps but restricts types and gives no isolation. |
| **Tier 0: static in-box Rust** | Same process, but goes through `Host` and the PEP. Panics are caught at the boundary. | Best (direct trait calls) | Rust | Binary upgrade only | Core (trusted code only) | Ships in `totemd` | **Use** for runtimes, storage, transports, API front-ends: code the project owns and reviews |
| **Tier 1: WASM component** (wasmtime, WASI 0.3) | Strong sandbox; memory and CPU (fuel/epoch) limits | Near-native compute; small CBOR copy at the boundary | Rust, Go, C/C++, JS, Python (componentize-py, pure-Python only) | Instance swap in milliseconds | One instance | One portable `.wasm` for every CPU, as an OCI artifact | **Default for third parties.** Device integrations, cloud APIs, automation engines, lenses. |
| **Tier 2: process over the wire** | OS process + sandbox (Landlock/seccomp/bubblewrap on Linux, Seatbelt on macOS), optional container | IPC cost; streams can use shared memory | Anything: Python (HA), Node (zwave-js, matter.js), vendor SDKs, GPU/LLM runtimes | Restart the process | One process | OCI image or per-language package with a lockfile | **Use** when a plugin needs native libraries, an existing ecosystem or another machine |

Diagram 4, plugin runtime layers:

```mermaid
flowchart TB
  subgraph Contract["One contract"]
    WIT["totem:kernel WIT world<br/>host imports + guest exports"]
    IFACE["Interface schemas<br/>.iface.toml, types in WIT syntax"]
  end
  subgraph Bindings["Generated bindings"]
    RS["Rust trait: Plugin + Host"]
    WG["wit-bindgen guest bindings<br/>Rust, Go, JS, Python"]
    PEER["totem-peer libraries<br/>wRPC over UDS, QUIC, WS"]
  end
  subgraph Tiers["Runtime tiers"]
    T0["Tier 0: static in-box Rust<br/>storage, transports, api.http, runtimes"]
    T1["Tier 1: WASM components in wasmtime<br/>integrations, automations, lenses"]
    T2["Tier 2: processes, local or remote<br/>ha-host Python, zwave-js, matter.js, vendor SDKs"]
    DY["Rust dylib: rejected"]
  end
  K["Kernel: one Host API, one PEP"]
  WIT --> RS
  WIT --> WG
  WIT --> PEER
  IFACE --> RS
  IFACE --> WG
  IFACE --> PEER
  RS --> T0
  WG --> T1
  PEER --> T2
  T0 --> K
  T1 -- "runtime.wasm plugin" --> K
  T2 -- "runtime.process plugin" --> K
  DY -. "no stable ABI, no isolation" .-> K
```

The **runtimes are plugins too**: `runtime.wasm` (wasmtime) and `runtime.process` are Tier 0 plugins implementing `system.runtime@1`. The kernel's boot loader only knows how to start statically linked plugins. Everything else is started by a runtime plugin, so a future `runtime.ebpf` or `runtime.microvm` (Firecracker) is just another plugin.

### 7.6 Lifecycle, supervision and crash recovery

Diagram 5, plugin lifecycle:

```mermaid
stateDiagram-v2
  [*] --> Resolved: manifest read, signature checked
  Resolved --> AwaitingApproval: new or widened grants
  AwaitingApproval --> Linking: user or policy approves
  Resolved --> Linking: grants unchanged
  Linking --> Activating: required services bound
  Linking --> Waiting: a required service is missing
  Waiting --> Linking: provider appears
  Activating --> Active: activate ok
  Activating --> Failed: activate error
  Active --> Degraded: health check fails
  Degraded --> Active: recovers
  Active --> Restarting: trap, crash or watchdog
  Degraded --> Restarting: unhealthy too long
  Restarting --> Activating: backoff elapsed
  Restarting --> Failed: circuit breaker opens
  Active --> Activating: new revision, hot reload
  Failed --> Activating: new revision or manual retry
  Active --> Stopped: disabled or uninstalled
  Failed --> Stopped: disabled or uninstalled
  Stopped --> [*]
```

Behaviour, much of it carried over from OpenCode's supervisor (O9, O10):

- **Generations.** Each activation is a generation tagged with the revision (a content hash of package + config). Registrations belong to the generation's scope and are dropped when it ends.
- **Last-good fallback.** If revision N+1 fails `activate`, the supervisor restores N and marks the plugin `Failed (kept N)` with an error ref, as `packages/core/src/plugin.ts` does.
- **Dependency DAG.** `requires.services` edges order activation. Cycles are rejected at resolve time. A missing provider leaves dependents in `Waiting` instead of failing the whole boot.
- **Kernel-owned state.** The graph, last values and registrations live in the kernel, and plugin-private state lives in a `storage.kv` namespace. A restarted plugin re-attaches to its existing Things (matched by alias) instead of re-creating them, so a crash never renames a light or breaks an automation.
- **Crash handling by tier.** A WASM trap or epoch timeout discards the instance and re-instantiates it from the cached compiled component (milliseconds). A process crash means exponential backoff, a circuit breaker after N crashes in a window, and a `repair` issue on the plugin Thing. Panics in Tier 0 are caught at the `Host` boundary (`catch_unwind` plus task abort), and repeated panics disable the plugin like any other.
- **While a plugin is down,** its Things go `availability = unknown` and their Samples `quality = stale`. Pending invocations fail with `unavailable`, and automations see that as a typed error, not a hang.
- **Hot reload.** Local plugins are watched in dev mode. Registry plugins reload on update. Thing identity survives because aliases are stable.

### 7.7 Versioning

| Thing versioned | Scheme | Compatibility rule |
|---|---|---|
| Kernel ABI (`totem:kernel` WIT world) | semver | Additive minors. A plugin declares `kernel = "^1.4"`. Old majors are kept by an adapter world for at least 24 months. |
| Core API (`/v1`) | path major + additive minors | Generated SDKs carry the version. A drift check in CI. Events are versioned individually, like OpenCode's durable event `version`. |
| Interfaces | major in the name, minor additive | Both sides negotiate the highest common minor. A **lens plugin** maps majors (`light.color@1 ↔ @2`) so automations written against @1 keep working. |
| Plugins | semver + content hash | A lockfile (`totem.lock`) pins hashes. Updates are staged (download → verify → canary activate → commit, or roll back to last good). |

### 7.8 Distribution, registry and signing

- **Format.** Wasm components and process bundles are published as **OCI artifacts** (the same registries as containers), with the manifest, Interface schemas, UI bundles and an SBOM as layers.
- **Signing.** Sigstore keyless signatures recorded in a transparency log, verified at install and at every boot. Publisher namespaces (`org.example.*`) are bound to verified identities. Local development plugins are unsigned and need an explicit "developer mode" grant.
- **Trust tiers** generalise HA's quality scale. *Listed* means it builds and the manifest is valid. *Verified* adds Interface conformance tests, a fuzzed decoder, and a reauth/retry rule set like HA's Silver tier. *Certified* adds code review, maintainer SLAs and Gold-tier device coverage. The registry runs the conformance suites automatically against simulated Things.
- **Install UX** shows the grants requested, Android/browser-extension style. Widening grants on update needs re-approval. Household policy (`plugin.install`) can restrict installs to certain tiers or publishers.
- Git URLs and local paths are allowed (like custom integrations), marked *unverified*.

## 8. Home Assistant compatibility bridge

### 8.1 Strategy: three routes, cheapest first

"Ingest everything HA supports" doesn't mean every device has to go through Python. Three routes, chosen per device:

1. **Native protocol plugins for ecosystems that already expose open protocols.** This needs no HA code at all: the **HA MQTT discovery** consumer (covers Zigbee2MQTT, Tasmota, ESPHome-over-MQTT and many DIY devices), the **ESPHome native API** (protobuf + Noise), **Matter** through the OHF Matter Server WebSocket API (matter.js), **Z-Wave** through zwave-js-server, and **Thread** through OTBR. HA's own docs show these are exactly the ecosystems HA reaches over a socket ([Z2M], [ESPH-API], [MATTER-JS], [ZWJS]).
2. **`ha-link`**: mirror an existing HA instance over its WebSocket API. Zero compatibility risk, and the default migration path.
3. **`ha-host`**: run unmodified HA integrations inside Totem, in sandboxed Python workers that host real HA core. This is for the long tail (vendor clouds, niche LAN protocols) without keeping a separate HA instance.

Both bridge plugins use the same **mapping layer** (`ha-map`, a Tier 1 component), so a light looks identical whichever route it took.

### 8.2 `ha-link` (talk to an existing HA)

- **Transport.** The HA WebSocket API (`auth` with a long-lived token → command phase) [HA-ws].
- **Initial sync.** `get_states` plus the registry list commands (`config/entity_registry/list`, `config/device_registry/list`, `config/area_registry/list`, `config/floor_registry/list`, `config/label_registry/list`) and `get_services`. Devices become Things, entities become Interface instances, areas and floors become Places, labels become Tags.
- **Live updates.** `subscribe_entities` (compressed `a`/`c`/`r` diffs) feeds Samples, plus `subscribe_events` for `*_registry_updated` to keep the graph in sync.
- **Actions.** `call_service` with `target` and `return_response` for actions that return data (weather forecasts, calendar events).
- **Setup.** Optionally proxies HA config flows over HA's config-flow endpoints, so users can add HA integrations from Totem's UI.
- **Identity.** Aliases `ha:<instance>:entity:<entity_id>` and `ha:<instance>:device:<device_id>`. Totem user overlays never write back to HA unless the user turns on two-way sync.
- **Limits.** One extra hop of latency (typically one LAN round trip), HA must keep running, HA automations stay in HA, and HA's admin token is a broad credential (stored in the vault, scoped to this plugin).

### 8.3 `ha-host` (run HA integrations unmodified)

**Rejected approach: reimplement `homeassistant.core` as a shim.** Integrations use a very large and fast-moving API surface: the entity platform, registries, the data-entry-flow framework, helpers, `probatio` schemas, translations and the loader. A shim would chase HA's monthly release train forever. The bridge runs **real HA core** and only adapts its edges.

**Design.**

- **Tier 2 supervisor plugin** (`ha-host`, Rust) manages one or more **HA workers**. Each worker is a headless `homeassistant` process at a pinned version, with its own config dir (HA `.storage` lives in the plugin's private data dir), its own `uv`-built venv, and HA's `package_constraints` applied. Workers run under the Tier 2 sandbox with grants (network allow-list, specific `/dev/serial/by-id/*`, D-Bus only if granted).
- **Inside each worker** is a small custom integration, `totem_bridge`, which speaks the Totem wire protocol through the Python `totem-peer` library:
  - **States → Samples.** It listens to `state_changed` and maps (entity, new_state) to Interface instance Samples through `ha-map`. `unavailable` maps to `availability = offline`, `assumed_state` to `quality = assumed`.
  - **Registries → graph.** Device and entity registry entries are mirrored and their update events followed. Device `identifiers`/`connections` become aliases, so a bulb seen both by `ha-host` and a native plugin merges into one Thing (`thing.upsert` merge hook).
  - **Actions → HA actions.** An Invocation becomes `hass.services.async_call(domain, action, data, target=…, blocking=True, return_response=…)`. Long-running actions return a Job Thing.
  - **Config flows → Setup flows.** Totem starts a flow on the worker (`config_entries.flow.async_init(domain, context={"source": "user"})`) and relays each step's form, serialised the same way HA's own frontend receives it, as a Totem Form. User input is sent back with `async_configure`. Reauth and reconfigure flows become Totem repair flows.
  - **Discovery → HA discovery flows.** Totem owns discovery (one mDNS/SSDP/DHCP/USB/BLE listener per host). The manifest matchers of every hostable integration are compiled into Totem matchers. On a match, the bridge calls HA's discovery-flow API with the corresponding ServiceInfo, as HA's own zeroconf/ssdp integrations do. HA's own discovery integrations are disabled in workers to avoid duplicate listeners.
  - **Bluetooth.** HA integrations that read BLE advertisements get them from a **remote scanner** registered in the worker and fed by Totem's `ble.scanner` plugin. This is the mechanism ESPHome Bluetooth proxies already use [ESPH-BTP], so the worker needs no BlueZ/D-Bus access.
  - **MQTT-based integrations** are pointed at Totem's `mqtt.broker` (or the user's broker).
  - **OAuth (application credentials).** HA's `http` component stays enabled, bound to loopback inside the worker. The Totem `api.http` front-end proxies only the OAuth callback path, so cloud integrations finish their OAuth dance unchanged.
  - **Mirror entities (optional).** For helper-style integrations that read other entities (template, group, derivative, utility_meter), the bridge can inject read-only mirror entities of selected Totem Things into the worker's state machine. Totem-native compute plugins are preferred for new setups.
- **Worker partitioning by dependency closure.** The plugin computes each integration's requirement closure from its manifest + HA's constraints. Official integrations of one HA release are tested together upstream, so by default they share **one worker per HA version**. Each custom (Marketplace) integration whose requirements conflict gets its own worker. Policy can also isolate integrations known to block the loop or crash. This is the direct fix for pain point P3. The cost is roughly one Python interpreter per worker (estimate: 100–250 MB RSS each, to be measured in Phase 2).
- **Upgrades.** A new HA version is a new `ha-host` plugin revision. The worker is started on a copy of its `.storage`, smoke-tested (every config entry must reach `loaded` or the same state as before), then promoted. Otherwise it rolls back to last good (7.6).

Diagram 6, HA bridge:

```mermaid
flowchart LR
  subgraph Totem["totemd"]
    K["Kernel: graph, bus, PEP"]
    MAP["ha-map<br/>domain to Interface mapping"]
    DISC["discovery plugins<br/>mDNS, SSDP, DHCP, USB"]
    BLE["ble.scanner plugin"]
    FE["api.http<br/>OAuth callback proxy"]
    HL["ha-link plugin"]
    HH["ha-host supervisor, Tier 2"]
  end
  subgraph W1["HA worker: core 2026.11, official integrations"]
    HC1["homeassistant core, headless"]
    BR1["totem_bridge integration"]
    I1["hue, nest, sonos, ...<br/>unmodified"]
  end
  subgraph W2["HA worker: custom integration with conflicting deps"]
    HC2["homeassistant core, headless"]
    BR2["totem_bridge integration"]
    I2["custom_components/vendor_x"]
  end
  HAI["Existing HA instance"]
  K <--> MAP
  MAP <--> HL
  MAP <--> HH
  HL -- "WebSocket API" --> HAI
  HH -- "wire protocol over UDS" --> BR1
  HH -- "wire protocol over UDS" --> BR2
  BR1 --- HC1
  HC1 --- I1
  BR2 --- HC2
  HC2 --- I2
  DISC -- "matched ServiceInfo" --> HH
  BLE -- "remote scanner adverts" --> HH
  FE -- "OAuth callback" --> HH
```

### 8.4 Mapping HA domains onto Interfaces

`ha-map` is data plus a little code. Every mapping is versioned and testable against HA's own entity test fixtures.

| HA domain (+ device_class / features) | Totem Interface(s) |
|---|---|
| `light` (+ `supported_color_modes`) | `power.switch@1`, `light.dimmable@1`, `light.color@1` (features from color modes) |
| `switch`, `input_boolean` | `power.switch@1` (`input_*` helpers → virtual Things) |
| `sensor` (+ `device_class`, `state_class`, unit) | `sensor.<semantic>@1` with unit and `retention` from `state_class` |
| `binary_sensor` (+ `device_class`) | `sensor.binary@1` with semantic (motion, door, smoke…) |
| `climate`, `water_heater`, `humidifier`, `fan` | `climate.hvac@1`, `climate.water_heater@1`, `air.humidity@1`, `air.fan@1` |
| `cover`, `valve` | `cover.position@1`, `valve@1` |
| `lock`, `alarm_control_panel` | `lock@1`, `security.alarm@1` (risk `security`) |
| `camera`, `image` | Stream `camera.video@1`, `media.image@1` |
| `media_player`, `remote` | `media.player@1`, `remote.ir@1` |
| `vacuum`, `lawn_mower` | `robot.mobile@1` (+ `robot.cleaning@1` / `robot.mowing@1`) |
| `weather` | `weather.current@1`, `weather.forecast@1` |
| `calendar`, `todo` | `calendar.store@1`, `tasks.list@1` |
| `event, button` | Event member; Action member |
| `number`, `select`, `text`, `switch` with `entity_category: config` | `config.parameter@1` (typed settable values with constraints) |
| `update` | `firmware.update@1` (`install` → Job Thing) |
| `device_tracker`, `person`, `zone` | `geo.position@1`; Person Thing; Place Thing with `geo.region@1` |
| `conversation`, `ai_task`, `stt`/`tts` | `llm.chat@1`, `speech.stt@1`, `speech.tts@1` |
| **anything else or not yet mapped** | **`ha.entity@1` passthrough**: `state: string`, `attributes: cbor-map`, Actions = that domain's HA actions with their schemas. Nothing is dropped, and agents can still use it. |

### 8.5 Limits of the bridge (stated plainly)

- **Performance and robustness inside a worker are HA's.** One event loop and one GIL per worker. The difference is that a misbehaving integration only stalls its own worker.
- **Fidelity is best-effort for integrations that depend on HA internals beyond entities, actions and flows.** Examples: integrations that register frontend panels or custom HTTP views (only the OAuth callback is proxied), Supervisor/Apps-dependent integrations (`hassio`; unsupported), and integrations that expect to see the whole home in `hass.states` (partly covered by mirror entities).
- **Assist intents and conversation agents** are mapped as LLM/speech Things, not as HA's intent pipeline. Sentence-level intent matching stays in HA if used through `ha-link`.
- **HA automations, scripts and blueprints** stay in HA under `ha-link`. A separate importer translates the common subset into Totem automations (12.5). Templates (Jinja) are only partly translatable.
- **Hardware:** integrations that open serial or USB devices need explicit device grants. Prefer the native plugin when one exists (ZHA → Totem zigbee plugin or Zigbee2MQTT).
- **Release coupling:** the bridge pins an HA version per worker. New HA releases are adopted after the automated smoke test, typically within days, not on HA's release day.
- **Licensing:** HA core is Apache-2.0, and workers are separate processes. Each integration's third-party Python dependencies keep their own licences; the registry SBOM surfaces them.

## 9. API, MCP, CLI, Code Mode and client extensibility

### 9.1 One schema, every surface

This is the OpenCode pipeline (O1–O4, O24) ported to Rust crates:

| Layer | Crate / artifact | Depends on | Notes |
|---|---|---|---|
| Wire types | `totem-schema` | nothing | Thing, Interface, Sample, Cause, Grant, Form… with a schema derive. Browser/`wasm32`-safe. |
| Operation table + event manifest | `totem-protocol` | schema | Every API operation declared once. Emits `openapi.json`, `asyncapi.json`, `mcp-catalog.json`, `cli.json`, WIT `totem:api@1` (for guests that call the API). |
| Kernel | `totem-kernel` | schema, protocol | Implements the operations. Contains no HTTP code. |
| Front-ends | `api.http`, `api.mcp`, `codemode.js` plugins | protocol | Adapters only: decode, authenticate (through an auth plugin), dispatch, encode. |
| Clients | `totem-client` (Rust), `@totem/client` (TS), `totem-client-py`, Swift, Kotlin | schema, protocol only | Generated. A CI drift check fails on stale output. |
| Embedded | `totem-embed` | kernel + protocol | In-process dispatcher, no listener (tests, appliances, simulators). |

```rust
// totem-protocol: declared once, consumed by every front-end plugin and every generator.
pub static OPERATIONS: &[Operation] = &[
    op! { id: "things.query",    http: GET   "/v1/things",                     in: ThingQuery,  out: Page<ThingView>,  verb: "thing.read",   mcp: read_only },
    op! { id: "things.get",      http: GET   "/v1/things/{id}",                in: ThingRef,    out: ThingView,        verb: "thing.read",   mcp: read_only },
    op! { id: "things.patch",    http: PATCH "/v1/things/{id}",                in: ThingPatch,  out: ThingView,        verb: "thing.write" },
    op! { id: "interfaces.get",  http: GET   "/v1/interfaces/{name}",          in: IfaceRef,    out: InterfaceView,    verb: "schema.read",  mcp: read_only },
    op! { id: "actions.invoke",  http: POST  "/v1/things/{id}/invoke",         in: InvokeInput, out: InvokeOutput,     verb: "thing.invoke", mcp: risk_from_member },
    op! { id: "events.stream",   http: GET   "/v1/events",                     in: StreamQuery, out: Stream<Envelope>, verb: "thing.observe" },
    op! { id: "history.query",   http: POST  "/v1/history",                    in: HistoryQuery,out: HistoryResult,    verb: "history.read", mcp: read_only },
    op! { id: "flows.start",     http: POST  "/v1/flows",                      in: FlowStart,   out: FlowStep,         verb: "flow.run" },
    op! { id: "flows.answer",    http: POST  "/v1/flows/{id}",                 in: FlowAnswer,  out: FlowStep,         verb: "flow.run" },
    op! { id: "permissions.list",http: GET   "/v1/permission-requests",        in: Empty,       out: Vec<PermRequest>, verb: "grant.read" },
    op! { id: "permissions.reply",http: POST "/v1/permission-requests/{id}",   in: PermReply,   out: Empty,            verb: "grant.decide" },
    op! { id: "grants.put",      http: PUT   "/v1/grants/{id}",                in: GrantSpec,   out: Grant,            verb: "grant.write" },
    op! { id: "plugins.install", http: POST  "/v1/plugins",                    in: InstallSpec, out: InstallPlan,      verb: "plugin.install" },
    op! { id: "code.execute",    http: POST  "/v1/code",                       in: CodeInput,   out: CodeResult,       verb: "code.run" },
    op! { id: "audit.query",     http: GET   "/v1/audit",                      in: AuditQuery,  out: Page<AuditEntry>, verb: "audit.read",   mcp: read_only },
];
// Automations, plugins, users and nodes have no special endpoints: they are Things.
// Creating an automation is an Action on the automation-engine Thing (automation.engine@1.propose).
```

### 9.2 REST + streaming (`api.http`)

- JSON by default and CBOR when negotiated. Errors are typed problem documents carrying the PEP reason when an action is denied.
- **Event stream** (`GET /v1/events?select=…&kinds=…&after=…&delivery=exact|coalesced`) over SSE or WebSocket:
  - **`exact`**: every envelope in order. A bounded queue per subscriber. On overflow the stream fails with `overflow` and the client resumes from its last durable `seq` (OpenCode `event-feed.ts` + `Bus.log` semantics).
  - **`coalesced`**: the latest value per channel, sent as initial snapshot + diffs (HA's `subscribe_entities` model). It never overflows. This is the right default for dashboards.
- Pairing endpoint for new clients, nodes and agents (O26).

### 9.3 MCP (`api.mcp`)

Totem is an MCP server over Streamable HTTP, and over stdio through `totem mcp` for local agents. The tool catalog is **generated** from `totem-protocol` and the live Interface registry:

| MCP tool | Backed by | Notes |
|---|---|---|
| `search` | `things.query` + Interface text search | Selector or natural-language query. Results are filtered to what the agent may read. |
| `describe` | `things.get` + `interfaces.get` | Returns each member with its JSON Schema, unit, range and risk, so the agent can construct a valid `invoke`. |
| `get_state, history` | `things.get`, `history.query` | `readOnlyHint` |
| `invoke` | `actions.invoke` | MCP tool annotations (`destructiveHint`, `idempotentHint`) derived from member risk and idempotency |
| `watch` | `events.stream` | Exposed as MCP **resources** (`totem://things/{id}`) with resource-update notifications for subscribed Things |
| `propose_automation, simulate_automation` | the automation engine Thing's Actions | See 12.4 |
| `run_code` | `code.execute` | Code Mode for multi-step work in one call |
| `plugin_scaffold, plugin_test` | dev-mode Actions on `system.devkit@1` | Only when developer mode is granted |

- **Typed tools mode.** For small homes or weak models, `api.mcp` can also expose one tool per (Interface, Action) with an enum of allowed Things, trimmed to a token budget the way OpenCode's `codemode/catalog.ts` summarises catalogs.
- **Asks become MCP elicitations.** When the PEP returns `ask`, the agent's client gets an elicitation request if it supports one, and the household's phones get a push notification either way. The tool call stays pending until someone answers or the request expires.
- **Identity.** Each connected agent is a Principal Thing (`kind = agent`) created at pairing or OAuth consent, with `on_behalf_of` = the consenting user. Grants start minimal (read the user's rooms, `ask` for every Action) and widen only through the user.

### 9.4 CLI (`totem`)

```sh
totem pair https://hub.local                     # pairing code → mTLS client cert or token
totem things ls --select 'interface:light.* in:place/kitchen'
totem get kitchen/ceiling light.dimmable.level
totem invoke kitchen/ceiling light.dimmable.set_level level=40 transition_ms=500
totem watch 'in:place/garage' --delivery coalesced
totem history 'alias:vin:5YJ3E1EA7KF000000' energy.battery.level --since 7d --every 1h
totem api actions.invoke id=01J… iface=power.switch@1 action=on   # any operation by operationId (O24)
totem run ./morning.js                            # Code Mode script through code.execute
totem plugin add oci://registry.totem.dev/org.example/zigbee:2.3 --review-grants
totem mcp                                         # stdio MCP bridge for local agents
```

The subcommand tree, flags and help text are generated from `totem-protocol` (clap), and the ergonomic verbs are thin aliases over operations. JSON output (`--json`) is the stable contract for scripts and agents.

### 9.5 Code Mode (`codemode.js`)

It follows OpenCode's Code Mode design (O23): programs reach the outside world **only** through host functions, under time, call-count and output limits, with a PEP check on every call. The runtime is a Tier 1 plugin (a JS engine compiled to WASM under wasmtime fuel limits). Namespaces are generated from the live Interface registry:

```js
// "Dim the living room for a movie, unless someone is cooking."
const cooking = (await things.get("kitchen/oven")).power.switch.on
if (cooking) return { skipped: "oven is on" }
const lights = await things.query("interface:light.dimmable@1 in:place/living-room")
await Promise.all(lights.map(l => l.light.dimmable.set_level({ level: 15, transition_ms: 3000 })))
await things.get("living-room/tv").media.player.select_source({ source: "Apple TV" })
return { dimmed: lights.length }
```

The same script can be saved as an automation action (12.2), so an agent's ad-hoc solution becomes a reviewed automation without being rewritten.

### 9.6 Client extensibility

| Level | What | Runs where | Comparable to |
|---|---|---|---|
| L1 **Declarative UI** | Cards, tiles, graphs, forms, maps (`ui.card@1` schemas), plus Setup flows (Forms) | Rendered natively by every client: web, iOS, Android, TV, watch, terminal | HA dashboard card config; OpenCode Forms (`schema/src/form.ts`) |
| L2 **Panels** | ES-module web components shipped in a plugin package, served by `GET /v1/plugins/{id}/ui/{part}` with a revision hash for reload | Web/desktop clients, in a sandboxed iframe with a capability-scoped `@totem/client` (plugin UI grants ∩ user grants) | OpenCode `gui-experimental` bundles + GUI registries (O11, O12); HA custom cards/panels |
| L3 **Client-local plugins** | Commands, keybinds, widgets installed into one client | That client | OpenCode TUI/GUI plugins |
| L4 **Clients as providers** | A client registers its own sensors, notify target, camera and NFC reader as Things | Phone, watch, car head unit, desktop | OpenCode client-provided MCP tools (O22); HA `mobile_app` |

Third parties can build whole clients (a wall tablet, a Stream Deck plugin, a car dashboard) on the generated SDK with no private API: Totem's own web UI uses the same public `/v1`.

### 9.7 Diagram 7: an agent turns on a light

```mermaid
sequenceDiagram
  autonumber
  actor A as Agent (MCP client)
  participant M as api.mcp plugin
  participant K as Kernel invoker + PEP
  participant P as policy.rules plugin
  participant Ph as Phone client
  participant Z as zigbee plugin
  participant S as transport.serial plugin
  participant C as Zigbee stick
  participant B as Bulb
  participant R as recorder + audit
  A->>M: tools/call search "lights in living room"
  M->>K: things.query as agent, on behalf of Alex
  K->>P: decide thing.read
  P-->>K: allow
  K-->>M: 3 Things with light.dimmable@1
  M-->>A: results and member schemas
  A->>M: tools/call invoke set_level level 80
  M->>K: actions.invoke with Cause
  K->>K: validate input against Interface schema
  K->>P: decide thing.invoke, risk none, principal agent
  alt policy says ask
    P-->>K: ask
    K->>Ph: permission request push
    K-->>M: pending
    M-->>A: elicitation, waiting for approval
    Ph->>K: allow for 1 hour
  else policy says allow
    P-->>K: allow
  end
  K->>K: invoke.before hooks, interlocks
  K->>Z: invoke light.dimmable set_level
  Z->>S: write frame on port stream
  S->>C: serial bytes
  C->>B: ZCL Level Control move to level
  Z-->>K: outcome done
  K-->>M: result ok
  M-->>A: tool result
  B->>C: attribute report level 80
  C->>S: serial bytes
  S->>Z: frame
  Z->>K: report Sample level 80, same Cause
  K->>R: bus fan-out, history row and audit entry
  K-->>M: resource updated notification
```

## 10. Security and permissions

### 10.1 Principals and authentication

- Principals are Things: **users, agents, plugins, automations, clients, nodes**. Authentication methods are plugins implementing `auth.method@1`: local passkeys and passwords, OIDC, **OAuth 2.1 for MCP clients** (consent creates the agent Principal), mTLS client certificates for nodes and clients, and short-lived **pairing codes** (O26).
- Front-end plugins never decide identity themselves. They pass credentials to the auth plugin and get back a signed `PrincipalContext` that the kernel verifies on each operation.

### 10.2 Authorization model

```rust
pub struct Grant {
    pub principal: Selector,          // "thing:01J…" or "kind:agent" or "member_of(household/adults)"
    pub verb: Verb,                   // thing.read | thing.observe | thing.invoke | thing.write | history.read | grant.* | plugin.* | code.run ...
    pub resource: Selector,           // "interface:light.* in:place/kitchen", "risk:security", "thing:01J…/lock@1/unlock"
    pub effect: Effect,               // Allow | Ask | Deny
    pub conditions: Vec<Condition>,   // time windows, presence ("someone home"), value bounds (16..26 °C), rate limits
    pub expires: Option<Timestamp>,
    pub source: GrantSource,          // policy | user | plugin-manifest | default
}
```

**Evaluation**, the same shape as OpenCode's `Permission.evaluate` and `ManagedPolicy` (O17, O18):

1. **Household policy** (managed layer, written by household admins or MDM-style for rental/business deployments). Its `deny`/`allow` cannot be overridden by lower layers.
2. **User and agent grants.** Within a layer, the **last matching rule wins**, so specific exceptions follow general rules.
3. **Plugin manifest grants**, as approved at install.
4. **Defaults by member risk class**, applied when nothing matches:

| Risk class | Users (adult) | Users (child/guest) | Agents | Automations (unattended) |
|---|---|---|---|---|
| `none` / `comfort` (lights, media, climate within bounds) | allow | allow in own rooms | ask → can be widened to allow | allow if approved at creation |
| `privacy` (cameras, location history, microphones) | allow | deny | ask, never "always" by default | approved per automation |
| `security` (locks, alarms, garage doors) | allow (optionally with step-up) | deny | **ask every time** unless policy allows | approved per automation with conditions |
| `safety` (ovens, heaters, robots, vehicles moving) | allow with interlocks | deny | ask every time, with interlocks | approved, with interlocks |
| `financial` (bank feeds, purchases) | allow for owner | deny | deny by default | deny by default |

- **Ask** creates a `permission.request` Thing and pushes it to the sponsor's clients. Replies are `once`, `for duration`, `always (becomes a Grant)` or `deny + feedback`, and the feedback is returned to the agent, like OpenCode's `CorrectedError`.
- **Unattended** principals (automations, schedules) never ask at runtime. They run with the grant set approved when the automation was activated, the equivalent of OpenCode's `Permission.Unattended`. A request they don't cover is denied and raises a repair issue.
- **Kill switch.** "Pause all agents" is a single household-policy toggle that adds a top-layer deny for `kind:agent`.

### 10.3 Plugin sandboxing

- Tier 1: no ambient authority. A component only gets the WIT imports its approved grants allow. Network goes through `net.http@1` / `net.socket@1` service Things with host allow-lists, and hardware through `transport.*` Things scoped to specific device paths or USB VID:PID.
- Tier 2: OS sandbox (Landlock + seccomp + namespaces on Linux, Seatbelt on macOS) with the same grant-derived allow-lists, a cgroup memory/CPU cap, and a private data dir.
- **Secrets** never sit in plugin config. The vault plugin (`vault.local`: XChaCha20-Poly1305 at rest, optional TPM/Secure Enclave key) issues **leases** that are audited, revocable and scoped to one plugin. OAuth refresh is done by the auth plugin, so most plugins only ever see a short-lived access token.

### 10.4 Audit

Every invocation, grant change, plugin install/update, secret lease, permission reply and policy change becomes an audit envelope. Each one carries the full `Cause` chain (principal, sponsor, parent cause, MCP request id). They are written to an **append-only, hash-chained** stream in storage (each entry includes the previous hash), queryable by `audit.query` and exportable. The UI's "What did the agent do?" view is just a filtered audit query.

## 11. Persistence and history

### 11.1 What is stored where

| Data | Shape | Owner | Default backend |
|---|---|---|---|
| Graph (Things, Relations, Interface impls), user overlays, grants, plugin config, automations | **Durable events** per aggregate (`aggregate = thing id`, `seq`, `version`) + periodic snapshots | kernel → `storage.log@1` | `storage.sqlite` (WAL) |
| Last value of every Property | In-memory cache, checkpointed | kernel → `storage.kv@1` | `storage.sqlite` |
| Samples and Occurrences history | Time series | `recorder` plugin → `storage.timeseries@1` | `tsdb.native` (chunked, compressed columns) |
| Statistics rollups | 5-min and hourly min/mean/max or sums | `recorder` | same |
| Audit | Append-only hash chain | kernel → `storage.log@1` (separate stream) | `storage.sqlite` |
| Blobs (clips, snapshots, firmware, packages) | Content-addressed | `storage.blob@1` | local FS; S3-compatible plugin |
| Plugin-private state | Namespaced KV with quota | plugin → `storage.kv@1` | `storage.sqlite` |

The storage interfaces are ordinary Interfaces, so large installs can swap in `storage.postgres` or a TimescaleDB/ClickHouse `storage.timeseries` plugin without kernel changes.

### 11.2 Event sourcing and resume

- Graph changes are durable events written before they are acknowledged, as in OpenCode's `Bus.publish` with a durable definition, and projected into the in-memory graph. Readers use `log(aggregate, after, follow)` to replay then go live, with a `synced` marker at the replay watermark (O14).
- Samples are **not** durable bus events. Writing every sensor tick into the authoritative log would make the log the bottleneck. They go to the last-value cache and fan out on the bus, and the recorder persists them according to retention.
- On restart the kernel replays the graph log (from the latest snapshot), restores last values with `quality = stale`, and upgrades them to `good` as providers report.

### 11.3 Retention, driven by Interface metadata

| `retention` on the Property | Raw samples | Rollups | HA analogue |
|---|---|---|---|
| `state` | 10 days (configurable) | none | states table |
| `measurement` | 10 days | 5-min + hourly min/mean/max, hourly kept forever | `state_class: measurement` |
| `total` | 10 days | hourly sums/growth kept forever | `total(_increasing)` |
| `none` | not recorded | none | excluded entities |

Privacy classes override this: `geo.position@1` defaults to 30 days and is encrypted at rest. `financial` members are kept only in the owning plugin's encrypted store unless a grant allows general history. Users override per Thing or per selector.

**Migration from HA.** The `ha-import` tool reads HA's recorder database (SQLite/MariaDB/PostgreSQL), long-term statistics and the `states_meta` mapping ([HA-dbschema]), and imports them as Totem rollups keyed by the alias mapping, so energy and climate history survives a migration.

## 12. Automation engine (a plugin)

### 12.1 Shape

The kernel knows nothing about automations. Three Interfaces define the extension point:

| Interface | Implemented by | Members |
|---|---|---|
| `automation.engine@1` | each engine plugin (`automation.flow` in-box; Node-RED-compatible, Lua or Rhai engines are possible) | Actions `propose(draft) → Proposal`, `validate`, `simulate(range)`, `activate(proposal)`, `export(format)` |
| `automation.rule@1` | one Thing per automation (it is also a Principal) | Properties `enabled`, `mode`, `last_run`, `revision`. Actions `run`, `enable`, `disable`. Events `run_started`, `run_finished`, `run_failed`. |
| `automation.node@1` | any plugin that adds trigger, condition or action types | e.g. `time` adds `cron`, `sun` and `at_offset`. `presence` adds `enter_place`. `zigbee` adds `button.pressed` with device-specific fields. `llm` adds `classify(text) → enum` as a condition. |

This is the Homey/HA "integrations contribute triggers" idea, generalised: node types are Interfaces, so every engine can use every plugin's nodes.

### 12.2 Rule format (in-box engine)

```yaml
id: precondition-car-cold-mornings
mode: single                       # single | restart | queued(n) | parallel(n)  (from HA)
triggers:
  - node: time.at_offset
    of: { action: calendar.store@1.next_event, thing: person/alex/calendar }
    offset: -30m
conditions:
  - node: compare
    left: { property: weather.current@1.temperature, thing: place/home }
    op: lt
    right: { value: 5, unit: "°C" }
  - node: presence.is_in
    thing: person/alex
    place: place/home
actions:
  - invoke: { thing: "alias:vin:7FCTGAAL0NN000000", action: climate.cabin@1.start, input: { target_c: 21 } }
    wake: allowed                    # this action may wake a sleeping vehicle
  - code: |                          # a Code Mode step, PEP-checked like everything else
      const soc = (await things.get("alias:vin:7FCTGAAL0NN000000")).energy.battery.level
      if (soc < 40) await things.get("person/alex").notify.target.send({ text: "Car below 40% before your trip" })
```

### 12.3 Execution semantics

- **Subscriptions.** The engine subscribes to the kernel with the selector union of all active triggers. The kernel delivers matching envelopes, so the engine never polls.
- **Identity.** Each rule runs as **its own Principal** with the Unattended grant set approved at activation (10.2). If a rule is edited so that it touches new members, it needs re-approval.
- **Loop protection.** Every effect carries the rule's `Cause`. The engine refuses to trigger a rule from envelopes caused by that same rule (configurable), and the kernel caps cause-chain depth.
- **Placement in a federation.** A rule runs on the node that is authority for the most Things it touches, so "door sensor → hallway light" keeps working when the hub is down.
- **Simulation.** `simulate(range)` replays recorded envelopes from history through the rule with a stubbed invoker and reports when it would have fired and what it would have called. The same machinery powers CI tests for plugins (cf. OpenCode's `packages/simulation` and `packages/http-recorder`).

### 12.4 Diagram 8: an LLM agent writes an automation

```mermaid
sequenceDiagram
  autonumber
  actor A as Agent
  participant M as api.mcp
  participant K as Kernel + PEP
  participant E as automation.flow engine
  participant H as recorder, history replay
  participant Ph as Alex phone
  participant L as Audit log
  A->>M: search car, calendar, weather, Alex presence
  M->>K: things.query and interfaces.get
  K-->>M: Things and member schemas
  M-->>A: schemas with risk classes
  A->>M: propose_automation with draft rule
  M->>K: invoke automation.engine propose
  K->>E: propose draft, cause agent on behalf of Alex
  E->>E: parse and type-check against Interfaces
  E->>E: derive required grants from touched members
  E->>H: simulate over last 14 days
  H-->>E: would have fired 6 times, 0 errors
  E-->>K: Proposal Thing, pending review
  K->>Ph: review request with summary, grants and simulation
  K-->>M: proposal id, pending
  M-->>A: pending human review
  Ph->>K: approve, add condition weekdays only
  K->>E: activate revision 1 with approved unattended grants
  E->>K: subscribe trigger selectors
  K->>L: authored by agent, approved by Alex, grants listed
  K-->>M: resource updated, rule active
```

### 12.5 Importers

- **From HA.** `ha-import` translates the common subset of HA automations, scripts and blueprints: state, numeric_state, time, sun, zone, event and device triggers; condition blocks; action, delay, wait, choose, repeat and parallel actions. It uses the `ha-map` alias table. Jinja templates are translated where they are simple expressions. Anything else is kept as an `ha-link`-delegated step and flagged for review.
- **From Node-RED.** A separate engine plugin can run Node-RED-style flows. It's the engine-as-plugin principle again.

## 13. Deployment topologies

Diagram 9, deployment topologies:

```mermaid
flowchart TB
  subgraph A["A. Single box"]
    A1["totemd, profile appliance<br/>kernel + in-box plugins"]
    A2["Tier 2 workers<br/>ha-host, zwave-js, matter.js"]
    A3["USB radios<br/>Zigbee, Thread, Z-Wave"]
    A1 --- A2
    A1 --- A3
  end
  subgraph B["B. Hub and edge nodes"]
    B1["Hub: totemd, profile appliance<br/>graph, automations, history"]
    B2["Edge node, basement<br/>profile node, zigbee plugin"]
    B3["Edge node, garage<br/>BLE OBD-II, door sensors"]
    B4["Edge node, office<br/>BLE scanner, presence"]
    B1 <-->|"QUIC + mTLS"| B2
    B1 <-->|"QUIC + mTLS"| B3
    B1 <-->|"QUIC + mTLS"| B4
  end
  subgraph C["C. Cloud relay or cloud core"]
    C1["Relay<br/>E2E tunnel and push, ciphertext only"]
    C2["Cloud-hosted core<br/>profile cloud"]
    C3["Remote clients and agents"]
  end
  C3 --> C1
  C1 <-->|"outbound tunnel from home"| B1
  C2 <-->|"federation"| B2
```

| Topology | When | How |
|---|---|---|
| **A. Single box** | Most homes. Pi 5 class, NUC, NAS, or a container. | One `totemd` (`profile = appliance`) with in-box plugins. Tier 2 workers are child processes (or containers if the host has a container runtime). Radios are plugged in. An OS image (Phase 4) is optional. |
| **B. Hub + edge nodes** | Large homes, radios far from the hub, outbuildings, a garage OBD dongle. | The same binary with `profile = node`, paired to the hub (pairing code → mTLS cert). Each Thing has one **authority** node. The hub keeps a replica of the graph and last values. Plugins whose grants name local hardware (`transport.serial: node=basement`) are placed on that node. Ordering uses hybrid logical clocks. **Partition behaviour:** each node keeps running its own Things and the automations placed on it (12.3), and reconciles by replaying its durable log to the hub on reconnect. |
| **C1. Cloud relay** | Remote access, push notifications, agents outside the LAN. | Home dials out to the relay. The relay forwards end-to-end encrypted streams (Noise/QUIC) and never holds keys. Push notification fan-out is the only cleartext metadata. |
| **C2. Cloud-hosted core** | No always-on hardware, or a managed service. | `profile = cloud` (OpenCode's workerd profile is the analogue, O27), with only edge nodes at home for radios. Automations touching home Things are placed on the home node, so the house works offline. |
| **D. Embedded** | Tests, simulators, vendor appliances. | `totem-embed` in-process (O4). |

## 14. Worked examples

### 14.1 A Zigbee bulb, end to end

Diagram 10, Zigbee pairing:

```mermaid
sequenceDiagram
  autonumber
  participant D as discovery.usb plugin
  participant K as Kernel
  actor U as User in web client
  participant Z as zigbee plugin, Tier 1
  participant S as transport.serial, Tier 0
  participant C as Zigbee stick
  participant B as Bulb
  D->>K: hotplug VID 10c4 PID ea60, serial by-id path
  K->>K: match manifests, propose setup flow for zigbee
  K-->>U: notification, Zigbee coordinator found
  U->>K: start flow, confirm port and grant
  K->>Z: flow step start with port
  Z->>S: open stream on granted port
  Z->>C: probe firmware, form network or restore backup
  Z->>K: upsert coordinator Thing, alias ieee, via host node
  U->>K: invoke zigbee.coordinator permit_join 120 s
  K->>Z: invoke permit_join
  B->>C: join and device announce
  C->>Z: announce frame
  Z->>B: interview endpoints and clusters
  Z->>Z: map OnOff, LevelControl, ColorControl to Interfaces
  Z->>K: upsert bulb Thing, alias zigbee ieee, via coordinator
  K-->>U: new Thing card, user puts it in Kitchen
  Z->>B: configure attribute reporting
  B->>Z: report on, level 100
  Z->>K: report Samples
```

1. **Install.** `org.example.zigbee` is a Tier 1 component. At install the user approves its grants: serial ports matched by discovery, `storage.kv` 64 MB, no network.
2. **Discovery.** `discovery.usb` (Tier 0) sees VID:PID `10c4:ea60`. The kernel matches it against **manifest data** (no plugin code runs) and proposes a Setup flow.
3. **Setup.** The flow binds the specific `/dev/serial/by-id/…` port. The zigbee plugin invokes `transport.serial@1.open` and gets a byte stream (Tier 0, zero-copy into the component's async stream). It forms a network (or restores a backup from `storage.kv`) and upserts the **coordinator as a Thing** (`zigbee.coordinator@1`, `via → host node`).
4. **Pairing.** `permit_join` is an Action. The bulb joins and the plugin interviews it, then maps ZCL clusters to Interfaces using its device database (the role of zigbee-herdsman converters or ZHA quirks): OnOff → `power.switch@1`, LevelControl → `light.dimmable@1`, ColorControl → `light.color@1` with `constraints` from the reported colour-temperature range.
5. **Placement.** The user drags the card into "Kitchen", which writes `located_in` as a user overlay. Existing grants with `in:place/kitchen` selectors now cover the bulb automatically.
6. **Control.** Any client, agent or automation calls `light.dimmable@1.set_level`. The flow is Diagram 7.
7. **Failure.** If the component traps, the runtime re-instantiates it, the bulb's Samples go `stale` for a moment, and the Thing keeps its id, room and automations.

### 14.2 A car (cloud API + OBD-II), one Thing

- **Providers.** `vehicle.rivian` (or `vehicle.tesla` / `vehicle.smartcar`), a Tier 1 component with grants `net.http: [api host allow-list]` and one Secret (the account's OAuth token, refreshed by `auth.oauth`). Plus `obd.elm327`, a Tier 1 component on the **garage edge node** with a `transport.ble@1` grant for one adapter.
- **One Thing from two plugins.** The cloud plugin reports the VIN and the OBD plugin reads it (Mode 09). Both upsert with alias `vin:…` and the `thing.upsert` hook merges them. Overlapping Interfaces become two instances (`energy.battery@1#cloud`, `#obd`), and a small **fusion** plugin (the same mechanism as presence fusion) publishes the canonical instance from the freshest good-quality sample. HA cannot merge them this way, because "a device belongs to a single config entry".
- **Sleeping vehicles.** `availability = asleep` is a normal state. Actions that wake the car are annotated `wakes_device = true`, grants can forbid waking (`conditions: no_wake`), and automations must say `wake: allowed` (12.2). The plugin enforces the vendor's rate limits, and the kernel enforces grant-level rate conditions.
- **Risk classes in practice.** `lock@1.unlock` is `security` (agents are asked every time). `geo.position@1` is `privacy` (30-day retention, agents need explicit grants). `climate.cabin@1` is `comfort`. `vehicle.charging@1.set_limit` is `comfort` with bounds (50–100%).
- **Diagnostics.** `diagnostics.obd@1` emits a `dtc_set` Event with the code. An automation turns that into a notification, and an agent can `describe` the code and look up history.
- **Automation.** The rule in 12.2 pre-conditions the cabin 30 minutes before Alex's first calendar event when it is below 5 °C. It runs on the hub; if the hub is down, the garage node can run the OBD-side parts only.

### 14.3 An LLM agent writes an automation

1. Alex connects an agent through MCP (OAuth consent → agent Principal `on_behalf_of = Alex`, starting grants: read Alex's places, ask for every Action).
2. Alex: *"When I leave for work on cold days, warm the car and remind me if the battery is low."* The agent calls `search`/`describe` and gets typed members and risk classes, not opaque entity ids.
3. The agent drafts the rule (12.2) and calls `propose_automation`. The engine type-checks it, derives the required grants (`climate.cabin@1.start` with wake, `notify.target@1.send`, reads of the calendar, weather and presence), and simulates it over 14 days of history (Diagram 8).
4. Alex reviews it on the phone: a plain-language summary, the grant list, "would have fired 6 times in 14 days". Alex approves and narrows it to weekdays.
5. The rule becomes a Thing and a Principal with exactly those grants. Its runs are audited with the cause chain `agent → proposal → Alex approval → rule run → invocation`.
6. If the agent later tries to edit the rule to also unlock the car, the new revision touches a `security` member, so it needs fresh approval and household policy may forbid it outright.

## 15. Risks and open questions

### 15.1 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| **Ecosystem gravity.** HA has ~1.6k integrations and a huge community. Bridge fidelity decides adoption. | High | High | Three-route strategy (8.1); conformance tests ranked by HA analytics install counts; `ha-link` as a zero-risk start. |
| **Over-generalisation.** Interface sprawl (five incompatible `light` variants) and agents unable to choose. | Medium | High | A curated `std-interfaces` with governance, lenses, ontology mappings (Matter, HA), and lint rules in the registry. |
| **WASM toolchain maturity.** WASI 0.3 was ratified in June 2026, and guest toolchains for Python/JS lag Rust. | Medium | Medium | Tier 2 is always available. Rust and Go SDKs first, the JS SDK second. |
| **Boundary overhead.** CBOR encode/decode and PEP checks on hot paths (energy meters at 10 Hz, many sensors). | Medium | Medium | Batched `report`, cached bindings, PEP decision caching per (principal, selector) with invalidation on grant change, zero-copy for Tier 0. |
| **Permission fatigue.** Too many asks → "always allow" everywhere. | High | High | Risk-class defaults, selector grants by room, proposal-time approval for automations instead of runtime asks, weekly digest of agent activity. |
| **Federation complexity.** Split-brain and conflicting writes. | Medium | Medium | Single authority per Thing (no multi-master), HLC ordering, durable log replay; CRDTs only for user overlays if needed. |
| **HA bridge maintenance.** Monthly HA releases, Python memory per worker. | High | Medium | Pinned versions, automated smoke tests, shared worker for official integrations, isolated workers only when needed. |
| **Supply-chain attacks on plugins.** | Medium | High | Signing + transparency log, grant review, trust tiers, sandbox by default, re-approval on grant widening. |

### 15.2 Open questions (with the current pick)

1. **Source of truth for the schema.** Picked: Rust types with a schema derive in `totem-schema`/`totem-protocol` (the OpenCode Effect-Schema pattern), emitting WIT, OpenAPI and JSON Schema. Alternatives: WIT as the hand-written source, or TypeSpec. Revisit after the Phase 0 codegen spike.
2. **Interface definition format.** Picked: `.iface.toml` with WIT type expressions. Alternative: pure WIT with doc-comment annotations (WIT has no custom attributes), or JSON Schema + annotations.
3. **Wire protocol for Tier 2.** Picked: wRPC. Fallback: framed CBOR-RPC with the same method set. To be decided after interoperability tests with the Python peer.
4. **Code Mode engine.** Picked: a JS engine compiled to WASM. Alternative: port OpenCode's pure interpreter (`packages/codemode`) to Rust, which is smaller and more controllable but a bigger build.
5. **Multi-provider merge policy.** Instances + fusion plugin (picked) vs. priority-based single provider per Interface.
6. **Config as files vs UI.** Picked: the event log is the truth, plus an export/import plugin for files (two-way sync is hard). Users who want GitOps get a `config.git` plugin.
7. **Federation consistency.** Single authority per Thing (picked) vs. CRDT-based multi-master for overlays.
8. **Matter controller.** Use the OHF Matter Server (matter.js) through Tier 2 (picked for now) vs. a native `rs-matter` controller later.
9. **Retention defaults for privacy classes**, and whether financial data enters general history at all (picked: no, by default).
10. **Name.** "Totem" is a placeholder.

### 15.3 Least-certain decisions

1. **Plugins are Things and services are Interfaces (6.2).** It is elegant and makes permissions and audit uniform. The risk is that routing storage and transport calls through the same invoke/PEP path adds latency and complexity to hot paths. Binding caches should cover it, but this needs a benchmark in Phase 0.
2. **`ha-host` running real HA core per dependency-closure worker (8.3).** It gives the best fidelity, but costs memory, has to track HA releases, and has edge cases (helpers that expect the whole home in `hass.states`). If Phase 2 measurements are bad, fall back to `ha-link` only plus native ports of the top integrations.
3. **Rust-derived schema plus CBOR payloads across a WIT boundary (7.4, 15.2-1).** This keeps one source of truth and dynamic Interfaces, but gives up static WIT typing at the plugin boundary (validated at runtime instead) and makes the Rust crate the de facto spec for non-Rust implementers.

## 16. Phased roadmap

| Phase | Months | Deliverables | Exit criteria |
|---|---|---|---|
| **0. Foundations** | 0–3 | Kernel (graph, bus, PEP, supervisor, hooks); `totem-schema`/`totem-protocol` + generators (OpenAPI, clap CLI, TS client) with a drift check; Tier 0 in-box plugins: `storage.sqlite`, `api.http`, `auth.local`, `policy.rules`, `vault.local`, `time`, `discovery.mdns`/`usb`, `mqtt.broker` + `mqtt.ha-discovery`, `esphome`; `std-interfaces` v0 (~40 Interfaces); web client shell with L1 cards; `ha-link`. | A Pi 5 controls Zigbee2MQTT and ESPHome devices natively and mirrors an existing HA instance. Benchmark of Things-as-services binding overhead (15.3-1). |
| **1. Agent-first + WASM** | 3–6 | `runtime.wasm` (wasmtime, WASI 0.3) + Rust/Go plugin SDKs; `api.mcp`; `codemode.js`; recorder + statistics; `automation.flow` v1 with simulation; audit; pairing; mobile client as provider (L4). | An MCP agent discovers, acts with ask/approve, proposes an automation, and the simulation → approval → audit path works end to end (Diagrams 7 and 8). |
| **2. Ecosystem bridges** | 6–12 | `runtime.process` + `totem-peer` (Python, TS, Go); `ha-host` with worker partitioning and `ha-map`; conformance on the top 200 HA integrations by install count; Matter (OHF server), Z-Wave JS, Thread OTBR, BLE scanner; registry with signing and trust tiers; `ha-import` (entities, automations, statistics). | A real HA home (≥150 entities) migrates with ≥95% of entities mapped to non-passthrough Interfaces and long-term statistics preserved. |
| **3. Scale-out** | 12–18 | Federation (hub + edge, authority, HLC); cloud relay; cloud profile; native Zigbee (EZSP/ZNP); lens plugins; L2 panel SDK; typed MCP tools mode; Postgres/TSDB storage plugins. | A 3-node home survives a hub outage with edge-placed automations still running, and reconciles cleanly on reconnect. |
| **4. Ecosystem** | 18+ | Certification programme, vendor plugins, appliance OS image, `rs-matter` controller evaluation, more agent protocols. | Third-party plugins outnumber in-box ones. |

## 17. Sources

**Home Assistant** (accessed 2026-11/12)

- [HA-arch] Inside Home Assistant Core: https://developers.home-assistant.io/docs/architecture/core
- [HA-registries] Registries and storage: https://contributors.home-assistant.io/architecture/core/registries/
- [HA-history] History and statistics: https://contributors.home-assistant.io/architecture/core/history
- [HA-lts] Long-term statistics: https://www.home-assistant.io/docs/configuration/long-term-statistics/
- [HA-dbschema] Recorder database schema: https://contributors.home-assistant.io/data/reference/database-schema/
- [HA-manifest] Integration manifest: https://developers.home-assistant.io/docs/creating_integration_manifest
- [HA-config-entries] Config entries: https://developers.home-assistant.io/docs/config_entries_index
- [HA-data-entry-flow] Data entry flow: https://developers.home-assistant.io/docs/data_entry_flow_index
- [HA-entity] Entity: https://developers.home-assistant.io/docs/core/entity
- [HA-entity-registry] Entity registry: https://developers.home-assistant.io/docs/entity_registry_index
- [HA-device-registry] Device registry: https://developers.home-assistant.io/docs/device_registry_index
- [HA-floors] Floors discussion: https://github.com/home-assistant/architecture/discussions/1021 and `homeassistant/helpers/floor_registry.py`
- [HA-fetching] Fetching data / DataUpdateCoordinator: https://developers.home-assistant.io/docs/integration_fetching_data
- [HA-blocking] Blocking operations: https://developers.home-assistant.io/docs/asyncio_blocking_operations/
- [HA-quality] Integration quality scale: https://developers.home-assistant.io/docs/core/integration-quality-scale/
- [HA-ws] WebSocket API: https://developers.home-assistant.io/docs/api/websocket
- [HA-rest] REST API: https://developers.home-assistant.io/docs/api/rest
- [HA-automation] Automations: https://www.home-assistant.io/docs/automation/basics/
- [HA-blueprint] Blueprints: https://www.home-assistant.io/docs/blueprint/
- [HA-supervisor] Supervisor: https://developers.home-assistant.io/docs/supervisor
- [HA-addons] Add-ons/Apps: https://developers.home-assistant.io/docs/add-ons
- [HA-deprecate] Deprecating Core and Supervised installs: https://www.home-assistant.io/blog/2025/05/22/deprecating-core-and-supervised-installation-methods-and-32-bit-systems
- [HA-marketplace] Publish a custom integration (Marketplace, formerly HACS): https://contributors.home-assistant.io/marketplace/guides/integrations
- [HACS] HACS integration requirements: https://hacs.xyz/docs/publish/integration
- [HA-deps] Problems with dependencies: https://www.home-assistant.io/faq/problems-with-dependencies
- [HA-171055] Custom integration requirements fail on 2026.4+: https://github.com/home-assistant/core/issues/171055
- [HA-llm] LLM API: https://developers.home-assistant.io/docs/core/llm/
- [HA-mcp-server] MCP server integration: https://www.home-assistant.io/integrations/mcp_server/
- [HA-mcp-client] MCP client integration: https://www.home-assistant.io/integrations/mcp/
- [HA-analytics] Analytics: https://analytics.home-assistant.io/
- Integration count: GitHub API tree of `home-assistant/core` `dev:homeassistant/components/`, 1,603 directories on 2026-12-01.
- [ZHA] https://www.home-assistant.io/integrations/zha
- [MATTER-PY] OHF Matter Server: https://github.com/matter-js/python-matter-server
- [MATTER-JS] OHF Matter(.js) Server and WebSocket API: https://github.com/matter-js/matterjs-server, https://github.com/matter-js/matterjs-server/blob/main/docs/websockets_api.md
- [ZWJS] zwave-js-server: https://github.com/zwave-js/zwave-js-server
- [Z2M] Zigbee2MQTT + HA discovery: https://www.zigbee2mqtt.io/guide/usage/integrations/home_assistant.html
- [ESPH-API] ESPHome API protocol: https://developers.esphome.io/architecture/api/protocol_details
- [ESPH-BTP] ESPHome Bluetooth proxy: https://esphome.io/components/bluetooth_proxy

**Prior art**

- [OH-concepts] https://www.openhab.org/docs/concepts/ · [OH-things] https://www.openhab.org/docs/concepts/things.html · openHAB add-ons: https://www.openhab.org/docs/developer/addons/addon
- [ST-edge] https://developer.smartthings.com/docs/devices/hub-connected/edge-architecture · [ST-caps] https://developer.smartthings.com/docs/edge-device-drivers/capabilities.html · driver model: https://developer.smartthings.com/docs/edge-device-drivers/driver.html
- [HUB-dev] Hubitat developer overview: https://docs2.hubitat.com/en/developer/overview · driver definition: http://docs2.hubitat.com/en/developer/driver/definition
- [HOMEY] Homey Apps SDK: https://apps.developer.homey.app/ · capabilities: https://apps.developer.homey.app/the-basics/devices/capabilities · [HOMEY-flow] https://apps.developer.homey.app/the-basics/flow · Node versions: https://apps.developer.homey.app/the-basics/app.md
- [IOB] ioBroker objects/states: https://iobroker.github.io/dev-docs/concepts/01-objects · js-controller: https://github.com/ioBroker/ioBroker.js-controller · adapter dev: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/dev/adapterdev.md
- [NODERED] https://nodered.org/about
- [MATTER-DM] Matter data model: https://handbook.buildwithmatter.com/how-it-works/data-model · https://developers.home.google.com/matter/primer/device-data-model
- [WRPC] https://github.com/bytecodealliance/wrpc · wasmCloud: https://wasmcloud.com/blog/wasmcloud-1-brings-components-to-enterprise/
- [WASI-03] WASI 0.3 (released 2026-06-11): https://wasi.dev/releases/wasi-p3 · https://bytecodealliance.org/articles/WASI-0.3
- [ABI] abi_stable: https://docs.rs/abi_stable · Rust plugin ABI pitfalls: https://nullderef.com/blog/plugin-start
- [RUST-*] houseflow: https://github.com/gbaranski/houseflow · Domus: https://github.com/aiyu-ayaan/Domus · HomeCmdr: https://homecmdr.dev/ · Moli OS: https://github.com/rudy-io/moli-os · rs-matter: https://github.com/project-chip/rs-matter

**OpenCode** (github.com/anomalyco/opencode, commit `ee368d2`). Files are cited inline in section 5. The main ones are `AGENTS.md`, `packages/schema/AGENTS.md`, `packages/protocol/src/api.ts`, `packages/client/script/generate.ts`, `packages/client/README.md`, `packages/client/src/mcp.ts`, `packages/sdk/README.md`, `packages/plugin/src/README.md`, `packages/plugin/src/effect/README.md`, `packages/plugin/src/host.ts`, `packages/plugin/src/gui/registries.ts`, `packages/core/src/plugin.ts`, `packages/core/src/plugin/supervisor.ts`, `packages/core/src/plugin/internal.ts`, `packages/core/src/plugin/module.ts`, `packages/core/src/plugin/hooks.ts`, `packages/core/src/state.ts`, `packages/core/src/bus.ts`, `packages/server/src/event-feed.ts`, `packages/core/src/permission.ts`, `packages/core/src/managed-policy.ts`, `packages/schema/src/config/policy.ts`, `packages/core/src/config/discovery.ts`, `packages/core/src/integration.ts`, `packages/schema/src/form.ts`, `packages/schema/src/schedule.ts`, `packages/codemode/README.md`, `packages/core/src/codemode/catalog.ts`, `packages/cli/src/commands/handlers/api.ts`, `packages/server/src/pairing.ts`, `packages/server/src/workerd.ts`.
