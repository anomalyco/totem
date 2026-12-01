# Totem: Architecture of a Rust Plugin-First "Connect Anything" Platform

> **Working Name:** Totem
> **Date:** December 1, 2026
> **Scope:** Microkernel home-automation and universal device/service/agent orchestration platform written in Rust, grounded in Home Assistant internals, prior art, and OpenCode's V2 architecture.

---

## 1. Executive Summary

- **Zero-privilege microkernel in Rust:** `totem-core` contains only six primitives—an in-memory capability graph, a dual durable/ephemeral event bus, a schema-validated command dispatcher, a backpressured stream broker, a declarative policy engine, and a plugin supervisor. Every storage engine, API front-end (HTTP/SSE, gRPC, MCP, Code Mode), auth provider, automation engine, protocol driver, and UI panel is a plugin registered through one uniform `PluginHost` contract.
- **Eight universal primitives replace Home Assistant's domain silos:** Everything—a Zigbee bulb, USB radio stick, Tesla/OBD-II vehicle, iPhone, Google Calendar, bank ledger, 3D printer, weather API, LLM, robot, room, floor, or person—is modeled as a **`Node`** implementing slotted, versioned **`Capability`** schemas that expose **`Signal`s** (twin state), **`Command`s** (actions), **`Stream`s** (high-rate/binary channels), and **`Event`s**, wired by typed **`Edge`s** and governed by **`Principal`** policies and scoped **`CredentialRef`** handles.
- **Three-tier layered plugin runtime (no untrusted `cdylib`):** Third-party and cloud/logic plugins default to **Tier 1 WebAssembly Components** (`wasmtime` + WASI 0.2/0.3 + WIT) for memory safety, fuel/epoch CPU limits, capability-only imports, and instant hot reload. Hardware radios, heavy native stacks, remote edge nodes, and Python integrations run as **Tier 2 out-of-process sidecars** over a Protobuf/gRPC Wire Protocol (UDS/stdio/mTLS). Distribution built-ins may compile as **Tier 3 static-linked Rust crates** bound to the exact same `PluginHost` trait.
- **Day-one Home Assistant ecosystem ingestion:** Two standard Tier-2 bridge plugins—`bridge-ha-remote` (live WebSocket/REST strangler-fig federation against an existing HA instance) and `bridge-ha-python` (per-integration isolated `uv` Python workers running a `Totem-Hass` compatibility shim)—ingest unmodified HA/HACS integrations while eliminating HA's global pip conflicts and single-event-loop stalls.
- **Schema-first single contract, mirroring OpenCode:** One pure `totem-protocol` crate (OpenAPI 3.1 + Protobuf + WIT) generates typed clients/SDKs, the CLI, the MCP server, and Code Mode's tool runtime. Client crates are strictly forbidden from importing `core` or `server`; an embedded SDK wires an in-process transport for zero-divergence tests and local apps.
- **Agent-first by construction:** MCP (tools, resources, event subscriptions), a structured-JSON CLI, and a confined **Code Mode** JS runtime (with token-budgeted progressive catalog discovery and `Promise.allSettled` concurrency) are first-class surfaces compiled from the same capability registry, with every agent action gated by policy and recorded in a tamper-evident audit log.
- **Non-overridable layered policy + `Unattended` safety:** Borrowing OpenCode's managed-policy split and wildcard rulesets, owner safety rules load first and cannot be weakened by plugins or agent sessions. Interactive calls can trigger human `ask`/`reply` (`once`/`always`/`reject`) push prompts; background automations and autonomous agent runs execute in `Unattended` mode where unresolved `ask` automatically settles to `deny`.
- **Decoupled persistence plugins:** State/graph + durable event sourcing (`StateStore`), high-frequency signal history + rollups (`TimeSeriesStore`), and media/G-code/artifacts (`BlobStore`) are separate pluggable ports—eliminating Home Assistant's single-database write contention.
- **Automations as pluggable, replay-testable subscribers:** Declarative durable DAGs (surviving restarts mid-timer), Code Mode reactive scripts, WASM state machines, and visual flow editors coexist as ordinary plugins and support deterministic dry-run replay against historical event logs before activation.
- **Seamless scale-out topologies:** The same binary and wire contract run on a single Raspberry Pi/Mini PC, scale to Hub + remote `totem-edge` satellites over mTLS gRPC/QUIC with local offline fallback, and expose remote/mobile/cloud-MCP access via an outbound-only encrypted tunnel plugin with zero open firewall ports.

---

## 2. Home Assistant Research Findings & Pain Points

### 2.1 Architectural Anatomy of Home Assistant

Research grounded in official documentation (`developers.home-assistant.io`, `home-assistant.io`, `hacs.xyz`) and `github.com/home-assistant/core` (`homeassistant/core.py`):

1. **Core Runtime (`homeassistant/core.py`):** Home Assistant Core is a single Python `asyncio` application centered on the `hass` (`HomeAssistant`) god-object holding four main subsystems ([Core Architecture](https://developers.home-assistant.io/docs/architecture/core), [`core.py`](https://github.com/home-assistant/core/blob/dev/homeassistant/core.py)):
   - **Event Loop:** Single-threaded `asyncio` loop executing all coroutines cooperatively.
   - **Event Bus (`hass.bus`):** Pub/sub backbone firing and listening to untyped string-keyed events (e.g., `state_changed`, `call_service`, `zwave_js_notification`).
   - **State Machine (`hass.states`):** In-memory map of `entity_id -> State(state: str, attributes: dict)`; every write emits `state_changed` on the Event Bus.
   - **Service / Action Registry (`hass.services`):** Registers domain-scoped callable actions (e.g., `light.turn_on`) invoked via target selectors (`entity_id`, `device_id`, `area_id`).
   - **Shared Mutable Bag (`hass.data = HassDict()`):** Global dictionary where integrations store arbitrary runtime state and coordinate references.
2. **Integrations & `manifest.json`:** Every integration owns a Python package under `homeassistant/components/<domain>/` (or `custom_components/<domain>/`) declaring a [`manifest.json`](https://developers.home-assistant.io/docs/creating_integration_manifest) with `domain`, `requirements` (PyPI pins), `dependencies` / `after_dependencies`, `iot_class` (`local_push`, `local_polling`, `cloud_push`, `cloud_polling`, `calculated`), `config_flow`, `codeowners`, and discovery matchers (`zeroconf`, `dhcp`, `ssdp`, `bluetooth`, `homekit`, `usb`, `mqtt`). Integrations split into a base *component* and *entity platforms* forwarded via `hass.config_entries.async_forward_entry_setups(entry, ["light", "sensor", ...])`.
3. **Config Entries & Config Flows:** Persistent integration instances are stored as [Config Entries](https://developers.home-assistant.io/docs/config_entries_index) (with explicit lifecycle states: `not_loaded`, `setup_in_progress`, `loaded`, `setup_error`, `setup_retry`, `migration_error`, `unload_in_progress`, `failed_unload`, plus newer *config subentries* for multi-location/multi-account nesting). Setup, reauth, reconfigure, and discovery are driven by [`ConfigFlow`](https://developers.home-assistant.io/docs/core/integration/config_flow) state machines (`async_step_user`, `async_step_dhcp`, `async_step_zeroconf`, `async_step_bluetooth`, `async_step_ssdp`, `async_step_hassio`, etc.) returning Voluptuous form schemas.
4. **Entity Model & Five Registries:** Integrations map vendor protocols onto fixed core entity domains (`light`, `switch`, `sensor`, `climate`, `lock`, `cover`, `camera`, `vacuum`, `weather`, `calendar`, `person`, etc.) refined by `device_class` and `EntityCategory` (`CONFIG`, `DIAGNOSTIC`). Metadata and user overrides live across five separate JSON-persisted registries:
   - [Entity Registry](https://developers.home-assistant.io/docs/core/entity) (`unique_id`, enabled/visible defaults, capability attributes)
   - [Device Registry](https://developers.home-assistant.io/docs/device_registry_index) (`identifiers`, `connections`, `config_entry_id`, `via_device`, `entry_type="service"`, `area_id`, `labels`)
   - [Area Registry](https://developers.home-assistant.io/docs/area_registry_index) (`floor_id`, `aliases`, `temperature_entity_id`, `humidity_entity_id`, `labels`)
   - Floor Registry & Label Registry
5. **DataUpdateCoordinator:** Standard [data fetching pattern](https://developers.home-assistant.io/docs/integration_fetching_data) so a single polled API endpoint updates many entities simultaneously without duplicate HTTP calls.
6. **Recorder, History & Long-Term Statistics:** The [Recorder](https://www.home-assistant.io/integrations/recorder) listens to `state_changed` and event bus traffic and writes to SQLite (default) or MariaDB/PostgreSQL. Detailed [history](https://www.home-assistant.io/integrations/history) purges after 10 days by default, while hourly long-term statistics are retained indefinitely.
7. **Automations, Scripts & Blueprints:** Declarative YAML/UI workflows structured as `Triggers -> Conditions -> Actions` ([Scripts & Automations](https://www.home-assistant.io/DOCS/SCRIPTS)), with community-shareable parameterized [Blueprints](https://www.home-assistant.io/docs/automation/using_blueprints).
8. **WebSocket & REST APIs:** The [WebSocket API](https://developers.home-assistant.io/docs/api/websocket) (`/api/websocket`) is the primary transport for the frontend and companion apps (auth handshake -> monotonically increasing command `id` -> `subscribe_events`, `call_service`, plus arbitrary integration-registered WS commands). The [REST API](https://contributors.home-assistant.io/core/internals/rest-api) (`/api/`) serves state reads, action calls, history, and templates.
9. **Supervisor, Apps (Add-ons) & HAOS:** [Home Assistant Supervisor](https://developers.home-assistant.io/docs/supervisor) orchestrates Docker containers on Home Assistant OS—managing Core upgrades/rollbacks, backups, and sidecar "Apps" (formerly Add-ons). Notably, HA's own [Matter](https://www.home-assistant.io/integrations/matter) and [Z-Wave JS](https://www.home-assistant.io/integrations/zwave_js/) integrations already evolved toward **external out-of-process servers** (Matter Server container, Z-Wave JS Server) talking to Core over WebSockets, whereas ZHA runs `zigpy` in-process (and many power users replace it with out-of-process Zigbee2MQTT).
10. **HACS -> Built-in Marketplace:** Historically, [HACS](https://www.hacs.xyz/) distributed unbundled custom integrations by cloning GitHub repos into `custom_components/`; as of Home Assistant 2026.11, HACS was absorbed into Core as the built-in Marketplace—though custom integrations still execute unsandboxed inside Core's Python process.
11. **Assist Voice Pipeline & MCP Server Integration:** [Assist Pipelines](https://developers.home-assistant.io/docs/voice/pipelines) chain `wake_word -> STT -> intent/conversation -> TTS` over WebSockets ([Conversation API](https://developers.home-assistant.io/docs/intent_conversation_api)). The official [Model Context Protocol Server](https://www.home-assistant.io/integrations/mcp_server) (`/api/mcp`, plus scoped toolset URLs like `/api/mcp/assist`) exposes configured "LLM API" toolsets, a default prompt, and a read-only `homeassistant://assist/context-snapshot` resource—though it remains bolted onto the existing entity/intent model rather than providing full graph/history/automation authoring or sandboxed scripting.
12. **Integration Quality Scale:** A four-tier rubric ([Bronze, Silver, Gold, Platinum](https://developers.home-assistant.io/docs/core/integration-quality-scale/rules)) enforcing UI config flows, test coverage (>95% at Silver), offline/reauth resilience, discovery, diagnostics, repair issues, strict typing, and async/session-injected dependencies.

### 2.2 What Works Well vs. Structural Pain Points

| Strengths to Preserve | Structural Pain Points to Eliminate |
|---|---|
| **Unified abstraction layer:** Any brand's bulb works with every dashboard, automation, and voice assistant from day one. | **Single-threaded Python `asyncio` + GIL bottleneck:** Any synchronous I/O, C-extension, or lazy import inside *any* integration blocks the entire event loop, causing WebSocket `PONG` timeouts and total UI freezes on large installations (e.g., [`home-assistant/core#167078`](https://github.com/home-assistant/core/issues/167078), [`#170096`](https://github.com/home-assistant/core/issues/170096), [Blocking Operations Docs](https://developers.home-assistant.io/docs/asyncio_blocking_operations)). |
| **Config flows & zero-YAML onboarding:** Guided multi-step UI wizards, auto-discovery, reauth, and reconfigure flows. | **Zero fault or security isolation:** Custom integrations share memory, `hass.data`, credentials, filesystem, and the main event loop with Core. A crash, memory leak, or malicious package compromises everything. |
| **Huge ecosystem (3,000+ integrations):** Unmatched real-world hardware & cloud coverage. | **Monolithic in-tree repo & global Python dependency conflicts:** Bundling thousands of integrations into one Python environment forces global PyPI version pins, painful transitive dependency clashes, slow startups, and tightly coupled monthly breaking releases. |
| **Local-first ethos & Quality Scale:** Strong transparency on `iot_class` and clear quality incentives (Bronze–Platinum). | **Rigid domain taxonomy & stringly-typed states:** Every entity's primary state is a 255-char string; complex multi-aspect objects (cars, 3D printers, bank feeds, LLMs) shatter into dozens of disconnected `sensor.*` / `button.*` / `select.*` entities with brittle naming conventions. |
| **Pragmatic split of heavy radio stacks:** Matter Server and Z-Wave JS proved the value of out-of-process protocol daemons. | **Fragile async/thread-safety rules & ephemeral automation state:** Developers must manually distinguish `async_*` vs thread-safe APIs ([Thread Safety Docs](https://developers.home-assistant.io/docs/asyncio_thread_safety)); long-running automations (`delay`, `wait_for_trigger`) lose state across Core restarts; single Recorder DB mixes operational and time-series writes. |

---

## 3. Prior-Art Comparison

| Platform | Core Data Model | Plugin / Driver Unit & Runtime | Isolation & Safety | Key Lesson for Totem |
|---|---|---|---|---|
| **Home Assistant** ([docs](https://developers.home-assistant.io/docs/architecture/core)) | Entity (domain + string state + attr dict), Device, Area, Floor, Label | Python integrations in-process; Supervisor Docker Apps | None for integrations; container-level for Apps | Keep config flows, discovery, Quality Scale, and local-first UX; abandon in-process Python monolith & rigid domains. |
| **openHAB** ([concepts](https://www.openhab.org/docs/concepts/index.html)) | Binding -> Thing (physical) -> Channel -> Link -> Item (logical) | Java OSGi bundles (in-JVM) | Module classpath only (shared JVM) | Separating physical protocol endpoints from logical capabilities is clean, but the Thing/Channel/Link/Item ceremony is too verbose for users & agents. |
| **SmartThings Edge** ([docs](https://developer.smartthings.com/docs/devices/hub-connected/edge-architecture)) | Device -> Component -> Capability (Attributes + Commands) | Sandboxed Lua drivers (one driver handles device class) | Lua VM sandbox per driver | Capabilities with typed attributes & commands + lightweight VM sandboxing per driver is the right mental model; generalize beyond IoT hardware. |
| **Hubitat Elevation** ([docs](https://docs2.hubitat.com/en/developer/overview)) | Device -> Capability (Attributes, Commands, Events); Apps | Groovy Drivers & Apps on local JVM | App/driver scoping on shared JVM | Clean split between Device Drivers (I/O) and Apps (automation/logic); local-only latency is prized. |
| **Homey Apps SDK** ([docs](https://apps.developer.homey.app/the-basics/devices)) | App -> Driver -> Device -> Capabilities; Flow cards (`when`/`and`/`then`) | Node.js process per App (sandboxed) | Separate OS process per app + manifest permissions | Per-plugin process/sandbox isolation + declarative manifest permissions prevent bad plugins from killing the hub. |
| **ioBroker** ([docs](https://iobroker.github.io/dev-docs/concepts/01-objects)) | Hierarchical dot-separated tree split into **Objects** (metadata) and **States** (fast values) | Multi-process Node.js Adapters managed by `js-controller` | Separate OS process per adapter instance | Separating slow-changing metadata (graph) from high-frequency state streams + multi-process crash isolation scales well. |
| **Node-RED** ([docs](https://nodered.org/docs/user-guide/concepts)) | Flows of Nodes (0..1 input, 0..N outputs) passing JSON `msg` envelopes + Config Nodes | Node.js npm node packages | None (shared Node runtime) | Great mental model for event-stream transformations & reusable connection configs; belongs as an *optional automation plugin*, not core. |
| **Matter Data Model** ([SiLabs](https://docs.silabs.com/matter/latest/matter-fundamentals-data-model), [Handbook](https://handbook.buildwithmatter.com/how-it-works/data-model)) | Fabric -> Node -> Endpoint -> Cluster -> Attribute / Command / Event | Standardized binary TLV clusters over IPv6/Thread/Wi-Fi | Fabric ACLs & CASE crypto | Best-in-class composable capability hierarchy; Totem's `Node -> Slotted Capability -> Signal/Command/Event/Stream` directly generalizes it to non-Matter domains. |
| **Rust Ecosystem Efforts** ([Domus](https://github.com/aiyu-ayaan/Domus), [`mat`](https://github.com/nogu3/mat), [`matter-spec`](https://docs.rs/matter-spec/latest/matter_spec/), `rs-matter`) | Domus: Rust hub + Matter bridge; `mat`: pure-Rust Matter CLI with strict JSON stdout; `matter-spec`: compile-time CSA cluster types | Native Rust crates / binaries (no universal plugin ABI yet) | Memory safety (Rust); no third-party plugin sandbox | Proves Rust native radio/Matter stacks (`rs-matter`, `mat`) and agent-friendly JSON CLIs are viable today, while showing the missing piece is a universal sandboxed plugin platform. |

---

## 4. OpenCode Architectural Patterns & Mapping to Totem

Inspection of `the OpenCode repo (github.com/anomalyco/opencode)` reveals a disciplined, agent-first client/server/plugin architecture. Every major pattern maps directly onto Totem's Rust workspace:

| OpenCode Pattern | OpenCode Source Evidence (File Paths) | How Totem Mirrors & Adapts It |
|---|---|---|
| **Strict Directed Package DAG** | `AGENTS.md` dependency rule; verified by bundler test in `packages/client/test/import-boundaries.test.ts` (`schema` -> `protocol` & `core` -> `server`; `client` never imports `core` or `server`) | Cargo workspace DAG: `totem-schema` -> `totem-protocol` & `totem-core` -> `totem-server`. `totem-client` depends strictly on `totem-schema` + `totem-protocol` (enforced by `cargo-deny` / CI workspace boundary checks). |
| **Single Schema-First `HttpApi` + Codegen + Stabilized OpenAPI** | `packages/protocol/src/api.ts`, `packages/protocol/script/generate-openapi.ts`, `packages/protocol/script/openapi-stabilize.ts`, `packages/client/script/generate.ts`, `packages/httpapi-codegen/src/index.ts` | `totem-protocol` defines every endpoint and type once (emitting stabilized `openapi.json` + Protobuf descriptors). Codegen emits Rust/TS/Python/Swift clients, `@deprecated` migration aliases, CLI specs, MCP tools, and Code Mode bindings. |
| **Embedded vs. Remote SDK Parity** | `packages/sdk/src/promise.ts` composes `Client` + `EmbeddedHost` via in-process `fetch` (`http://opencode.local`) | `totem-sdk` wraps `totem-core` + `api-http` over an in-memory `tower::Service` transport, exposing the exact same `TotemClient` API whether embedded in tests/desktop or talking over HTTPS/QUIC. |
| **Built-ins Are Just Plugins (Zero Privileged Paths)** | `packages/core/src/plugin/internal.ts` registers `EditTool`, `ReadTool`, `ShellTool`, `VcsGitPlugin`, `Config*Plugin`, `ProviderPlugins`, `BrowserPlugin` as standard `InternalPlugin`s; `packages/core/src/plugin/supervisor.ts` orders `[...pre, ...packages, ...post]`, handles selector enable/disable, and retains the last good generation on load failure; `packages/core/src/plugin/service.ts` provides `awaitActivation` | Built-in plugins (`storage-sqlite`, `api-http`, `api-mcp`, `auth-local`, `auto-declarative`, `std-traits`) implement the exact same `Plugin` contract and `PluginHost` API as third-party plugins. `PluginSupervisor` resolves boot order, supports selector disable/override, retains previous generations on failed hot-reloads, and gates cold startup with `await_activation()`. |
| **Transform Hooks vs. Runtime Hooks + Scoped Cleanup** | `packages/plugin/src/effect/README.md`, `packages/plugin/src/effect/plugin.ts`, `packages/plugin/src/effect/registration.ts`, `packages/core/src/plugin/host.ts` | **Transform hooks** synchronously derive fresh immutable snapshots of registries (capabilities, graph views, UI menus, policies) on change without mutating prior reads. **Runtime hooks** intercept live dispatch (command pre/post hooks, signal transforms) in registration order. Every registration is owned by a plugin's `Drop`/cancellation scope and auto-unregisters on unload/crash. |
| **Dual Durable/Ephemeral Event Bus + Bounded SSE Feed + Client Resync** | `packages/core/src/bus.ts` (per-aggregate monotonic `seq`, atomic `commit` projection callback, versioned durable decoding), `packages/server/src/event-feed.ts` (bounded dropping queue `SubscriberCapacity = 4_096`, `SubscriberOverflowError`), `packages/server/src/handlers/event.ts` (`server.connected` + 15s heartbeat), `packages/client/src/shared-events.ts` (multiplexed subscriber fan-out always delivering `server.connected`) | `totem-core` Bus separates **durable** events (persisted with monotonic per-aggregate `seq` and atomic projection commit) from **ephemeral** events. `api-http` streams SSE/WS with bounded per-subscriber queues (evicting slow consumers cleanly instead of OOMing the hub), `Last-Event-ID` replay, heartbeats, and mandatory `server.connected` resync markers in `totem-client`. |
| **Layered Config with Non-Overridable Managed Policies** | `packages/core/src/config.ts` splits managed policies to load *first* (earliest-loaded wins policy precedence) while managed settings load *last*, preventing project/integration configs from weakening org policy | Totem splits **Owner/Safety Policies** (evaluated first, non-relaxable) from **Runtime Settings** (system -> hub -> room/group -> plugin -> user overrides), so a rogue plugin or agent session can never disable physical/financial guardrails. |
| **Wildcard Permission Rulesets + Interactive `ask` + `Unattended` Override** | `packages/schema/src/permission.ts` (`Rule`, `Reply: once/always/reject`, `Effect: allow/deny/ask`), `packages/core/src/permission.ts` (`evaluate`, `Unattended` context reference settling `ask -> deny`) | Core Policy Engine evaluates wildcard `(principal, action, resource)` rules with interactive `permission.asked` / `permission.replied` prompts for live humans, and strict `Unattended` resolution (`ask -> deny`) for automations, schedules, and background agents. |
| **Agent-First Triad: MCP + Raw API CLI + Confined Code Mode** | `packages/core/src/mcp/index.ts`, `packages/client/src/mcp.ts` (reverse client-MCP over WS), `packages/cli/src/commands/handlers/api.ts`, `packages/core/src/codemode/tool.ts`, `packages/core/src/codemode/catalog.ts` (token-budgeted progressive summary), `packages/codemode/src/openapi/index.ts` (`fromSpec`) | `api-mcp` exposes tools, resources, subscriptions, and reverse client-MCP (allowing edge agents/devices to register tools over WS); `totem api` invokes any OpenAPI op directly; `api-codemode` runs confined JS scripts with token-budgeted progressive catalog `search()` synthesized directly from the live OpenAPI + Capability registry. |
| **Unified Multi-Surface Client Plugins** | `packages/plugin/src/gui/plugin.ts`, `packages/plugin/src/gui/host.ts`, `packages/desktop/src/main/plugin/host.ts`, `packages/plugin/src/tui/plugin.ts`, `packages/tui/src/component/panel-host.tsx` (`<Slot path="session.panel" />`, `<id>.*` prefixing, `compose()` for built-ins) | One Totem plugin package can bundle server logic + declarative SDUI cards + sandboxed Web/Desktop/TUI panels targeting named slots (`dashboard.card`, `node.detail`, `settings.panel`), with built-in UI features mounted through the exact same client host and `<plugin-id>.*` namespacing. |
| **Experimental API Graduation Discipline** | `AGENTS.md` Experimental API section (`/api/experimental/<group>/...`, `experimental.*` hooks, codegen aliases on graduation) | New Totem endpoints and plugin hooks incubate under `/api/v1/experimental/...` and `experimental.*` before graduating to stable versioned contracts with automated deprecation aliases. |

---

## 5. Core Primitives & Ultra-Generalized Data Model

### 5.1 Design Thesis: Why Eight Primitives—and Zero Domains—in Core

Home Assistant hard-codes domain nouns (`light`, `climate`, `person`, `area`, `floor`, `device`, `service`) into Core. The moment you connect something that does not fit a 2015 smart-home taxonomy—a Rivian with both cloud API and local CAN telemetry, a Bambu 3D printer with three independent thermal zones plus an RTSP camera plus G-code streaming, a SimpleFIN bank feed, or an LLM inference endpoint—the domain abstraction leaks and decomposes into dozens of unstructured `sensor.*` and `button.*` entities.

Totem removes *all* domain nouns from the microkernel. Core understands only **eight orthogonal primitives**:

1. **`Node`** — Any addressable thing, actor, place, account, radio, service, or logical group (ULID `id`, `display_name`, `tags`, `liveness: online | degraded | offline | virtual`, provenance, arbitrary indexed `metadata`). Rooms, floors, buildings, people, bulbs, cars, calendars, bank accounts, and LLMs are all `Node`s.
2. **`Capability`** — A versioned, schema-defined behavioral contract (`uri`, e.g., `std.power@1`, `std.thermal@1`, `std.ledger@1`, `std.inference@1`) attached to a `Node` under a named **`slot`** (e.g., `hotend`, `bed`, `chamber`). Multiple plugins can attach *different* capability slots to the **same `Node`** (solving multi-source device fusion cleanly). Capabilities are registered by schema plugins (e.g., `std-traits`), never hard-coded in Core.
3. **`Signal`** — A typed, schema-validated, time-varying state belonging to a `(Node, Capability slot)`. Uses a **digital-twin** pair: `reported` (last confirmed ground truth + timestamp + `quality`) and optional `desired` (target value pending convergence), plus UCUM unit metadata (`degC`, `W`, `km`, `USD`).
4. **`Command`** — A typed, schema-validated action on a `(Node, Capability slot)` declaring `input_schema`, `output_schema`, `idempotency` (`idempotent | non_idempotent | keyed`), and `side_effect_class` (`read | mutate_local | mutate_physical | security_sensitive | financial | external_network`) used directly by the Policy Engine.
5. **`Stream`** — A continuous, high-rate, or opaque byte/frame/record channel on a `(Node, Capability slot)` (`direction: ingress | egress | duplex`, `media_type`, `codec`, backpressure policy). Keeps video (RTSP/WebRTC), audio (mic/TTS), raw USB/serial radio frames, OBD-II CAN bus frames, 3D-printer G-code/console feeds, and LLM token streams *out* of the transactional state machine.
6. **`Edge`** — A typed, directed, attributed graph relation `(src_node, rel_type, dst_node, attrs)`. Replaces HA's separate Area, Floor, Label, `via_device`, and Person-tracker registries with one queryable property graph (`located_in`, `part_of`, `paired_via`, `powered_by`, `owned_by`, `tracks`, `subscribed_to`, `parked_at`).
7. **`Event`** — An immutable, typed, timestamped fact emitted on the Event Bus—either **durable** (persisted with monotonic `seq` per `aggregate_id`) or **ephemeral** (high-frequency transient notifications). Captures instantaneous occurrences that are not state (button double-tap, transaction posted, print layer complete, geofence crossed, command audited).
8. **`Principal` & `CredentialRef`** — Every caller (Human, Agent, Plugin, EdgeNode, Automation) is a typed `Principal` evaluated by the Policy Engine. Secrets never sit raw in Node config: plugins hold opaque `CredentialRef` handles resolved on demand through a pluggable Vault/Keychain plugin with explicit scope checks.

### 5.2 Entity-Relationship Diagram

*(Rendered & verified: [`diagrams/04-data-model.svg`](./diagrams/04-data-model.svg))*

```mermaid
erDiagram
    PLUGIN ||--o{ NODE : "owns / contributes"
    PLUGIN ||--o{ CAPABILITY_SCHEMA : "registers"
    NODE ||--o{ CAPABILITY_INSTANCE : "implements"
    CAPABILITY_SCHEMA ||--o{ CAPABILITY_INSTANCE : "defines"
    CAPABILITY_INSTANCE ||--o{ SIGNAL : "exposes state"
    CAPABILITY_INSTANCE ||--o{ COMMAND : "exposes actions"
    CAPABILITY_INSTANCE ||--o{ STREAM : "exposes channels"
    NODE ||--o{ EDGE : "source"
    NODE ||--o{ EDGE : "target"
    NODE ||--o{ EVENT : "emits"
    PRINCIPAL ||--o{ POLICY_RULE : "governed by"
    PRINCIPAL ||--o{ CREDENTIAL_REF : "holds"
    PLUGIN ||--o{ CREDENTIAL_REF : "uses scoped"

    PLUGIN {
        string id PK
        string version
        string runtime_tier
        string status
        string generation_rev
    }

    NODE {
        string id PK
        string display_name
        string[] tags
        string liveness
        json metadata
    }

    CAPABILITY_SCHEMA {
        string uri PK
        int major_version
        json signal_schemas
        json command_schemas
        json stream_schemas
    }

    CAPABILITY_INSTANCE {
        string node_id FK
        string slot PK
        string capability_uri FK
        string owner_plugin_id FK
    }

    SIGNAL {
        string id PK
        string name
        json reported_value
        json desired_value
        string unit_ucum
        timestamp updated_at
        string quality
    }

    COMMAND {
        string name PK
        json input_schema
        json output_schema
        string side_effect_class
    }

    STREAM {
        string name PK
        string direction
        string media_type
        string codec
    }

    EDGE {
        string src_node_id FK
        string rel_type
        string dst_node_id FK
        json attributes
    }

    EVENT {
        string id PK
        string aggregate_id
        int64 seq
        string event_type
        boolean durable
        json payload
        timestamp occurred_at
    }

    PRINCIPAL {
        string id PK
        string kind
        string auth_provider
    }

    POLICY_RULE {
        string id PK
        string tier
        string principal_glob
        string action_glob
        string resource_glob
        string effect
    }

    CREDENTIAL_REF {
        string id PK
        string vault_plugin_id
        string[] scopes
    }
```

### 5.3 Universal Generality Proof: 11 Real-World Things, Zero Special Cases

| Thing | `Node` | `Capability` Slots | `Signal`s | `Command`s | `Stream`s | `Edge`s & `Event`s |
|---|---|---|---|---|---|---|
| **Light Bulb** | `node.bulb_kitchen_1` | `power: std.power@1`, `dimmer: std.dimmer@1`, `color: std.color@1` | `on`, `level`, `xy`, `kelvin`, `lqi` | `power.set`, `dimmer.set`, `color.transition` | — | `paired_via -> node.zigbee_usb`, `located_in -> node.kitchen` |
| **Zigbee USB Stick** | `node.zigbee_usb` | `radio: std.radio.ieee802154@1`, `hw: std.usb_device@1` | `channel`, `pan_id`, `permit_join_remaining` | `radio.permit_join`, `radio.backup_nvram` | `frames: raw_zcl_duplex` | `attached_to -> node.hub_main`; Event: `radio.device_joined` |
| **Car (Tesla/Rivian/OBD-II/Smartcar)** | `node.car_model_y` | `battery: std.battery@1`, `geo: std.geolocation@1`, `lock: std.lock@1`, `hvac: std.climate@1`, `diag: std.telemetry.obd2@1` | `soc_pct`, `range_km`, `lat/lon`, `locked`, `cabin_temp`, `odometer_km` | `lock.unlock` (`security_sensitive`), `hvac.precondition`, `charge.set_limit` | `can_bus: application/x-can-frames` (from OBD-II plugin) | `owned_by -> node.person_alex`, `parked_at -> node.garage`; Event: `geo.zone_entered` |
| **Phone** | `node.phone_alex` | `geo: std.geolocation@1`, `notify: std.notification@1`, `battery: std.battery@1`, `focus: std.presence@1` | `lat/lon`, `battery_pct`, `charging`, `dnd_mode` | `notify.send`, `notify.request_approval` | `mic: audio/opus` (voice assist) | `carried_by -> node.person_alex`; Event: `notify.action_clicked` |
| **Calendar** | `node.cal_work` | `cal: std.schedule@1` | `next_event_summary`, `next_event_start`, `busy_now` | `schedule.list_range`, `schedule.create`, `schedule.cancel` | — | `owned_by -> node.person_alex`; Event: `schedule.event_starting` |
| **Bank Feed** | `node.acct_checking` | `ledger: std.ledger@1` | `balance_available`, `balance_current`, `currency` | `ledger.sync`, `ledger.query_txns` (read); `ledger.transfer` (`financial`, default `deny`) | — | `owned_by -> node.person_alex`; Event: `ledger.transaction_posted` |
| **3D Printer** | `node.printer_x1c` | `job: std.fabrication.fdm@1`, `hotend: std.thermal@1`, `bed: std.thermal@1`, `chamber: std.thermal@1`, `cam: std.camera@1` | `state`, `progress_pct`, `layer`, `temp_c` (x3), `filament_grams` | `job.pause`, `job.cancel`, `thermal.set_target`, `job.start` | `video: video/h264`, `gcode_in: text/gcode`, `console: text/plain` | `located_in -> node.workshop`, `powered_by -> node.plug_printer`; Event: `fabrication.layer_changed`, `fabrication.finished` |
| **Weather Service** | `node.wx_home` | `wx: std.weather@1`, `solar: std.astronomy@1` | `temp_c`, `precip_prob`, `wind_kph`, `uv_index`, `sunrise` | `wx.forecast(hours)` | — | `applies_to -> node.home`; Event: `wx.alert_issued` |
| **LLM Service** | `node.llm_claude` | `llm: std.inference@1`, `quota: std.usage@1` | `healthy`, `latency_ms`, `tokens_today` | `inference.complete`, `inference.embed` | `tokens: text/event-stream` | `uses_credential -> cred.anthropic`; Event: `inference.rate_limited` |
| **Robot (Vacuum / ROS)** | `node.bot_roborock` | `nav: std.robotics.nav@1`, `clean: std.cleaning@1`, `battery: std.battery@1`, `lidar: std.spatial_map@1` | `pose_xy`, `mission_state`, `docked`, `battery_pct` | `nav.goto_node`, `clean.zone`, `nav.return_dock`, `nav.estop` | `telemetry: application/x-ros2`, `cam: video/h264` | `docked_at -> node.hallway`, `maps -> node.floor_1`; Event: `robotics.stuck` |
| **Person** | `node.person_alex` | `presence: std.presence@1`, `pref: std.preferences@1` | `home_state`, `current_zone_node_id`, `asleep` | `presence.override` | — | `tracked_by -> node.phone_alex`, `owns -> node.car_model_y`, `resident_of -> node.home` |

### 5.4 Justification Against Home Assistant's Model

- **Multi-slot Capabilities > Single-Domain Entities:** A 3D printer needs three thermal controllers (`hotend`, `bed`, `chamber`) on one `Node`—in HA this spawns 25+ flat entities whose relationships are only recoverable by string-prefix conventions. Slotted capabilities make every sub-function strongly typed and graph-discoverable.
- **Multi-Plugin Node Fusion:** HA enforces *"A device belongs to a single config entry"* ([Device Registry Docs](https://developers.home-assistant.io/docs/device_registry_index)). In Totem, a car `Node` can receive `std.battery@1` + `std.lock@1` from a cloud Smartcar WASM plugin *and* `std.telemetry.obd2@1` from a local garage OBD-II sidecar simultaneously, merged by canonical external identity keys (e.g., `vin:...`), with explicit per-slot plugin ownership.
- **Graph Edges > Five Separate Registries:** Rooms inside floors inside buildings, devices powered by smart plugs, people tracked by phones, and bulbs paired via coordinators are all uniform `Edge` queries—eliminating special-case Area/Floor/Label registries while allowing arbitrary spatial and logical hierarchies.
- **First-Class `Stream` Primitive:** Prevents binary/high-frequency workloads (cameras, voice pipelines, Zigbee/CAN frames, LLM streaming) from polluting the state machine or Recorder DB.

---

## 6. Rust Microkernel Core & Plugin Architecture

### 6.1 System Context

*(Rendered & verified: [`diagrams/01-system-context.svg`](./diagrams/01-system-context.svg))*

```mermaid
flowchart TB
    subgraph Humans["Human & Third-Party Surfaces"]
        Web["Web / Desktop App<br/>(Plugin-Extensible UI)"]
        Mobile["Mobile Companion App"]
        CLI["totem CLI"]
    end

    subgraph Agents["AI Agents & Automation"]
        MCPClient["External AI Agents<br/>(Claude / OpenCode / Codex)"]
        CodeMode["Code Mode Scripts<br/>(Confined JS Sandbox)"]
    end

    subgraph CoreHost["Totem Server (Rust Microkernel + Built-in Plugins)"]
        API["API Front-End Plugins<br/>(HTTP/SSE · gRPC · MCP · Code Mode)"]
        Kernel["Totem Microkernel<br/>(Graph · Event Bus · Dispatcher · Stream Broker · Policy · Supervisor)"]
        Store["Persistence Plugins<br/>(State SQLite/PG · TimeSeries · Blob)"]
        Auto["Automation Plugins<br/>(Declarative · CodeMode · WASM)"]
    end

    subgraph Plugins["Provider & Bridge Plugins (Tier 1 WASM · Tier 2 Sidecar)"]
        WASM["WASM Plugins (Wasmtime/WIT)<br/>Calendar · Bank · Weather · Smartcar · LLM"]
        Sidecar["Sidecar Drivers (gRPC/UDS)<br/>Zigbee · Matter · Z-Wave · OBD-II · 3D Printer · Robot"]
        HABridge["HA Compatibility Bridge<br/>(Remote WS + Isolated Python Workers)"]
    end

    subgraph World["Physical & Digital World"]
        LocalHW["Local Radios & Hardware<br/>Zigbee/Thread · BLE · CAN · Cameras"]
        Cloud["Cloud APIs & Services<br/>Tesla · Plaid · Google · OpenAI"]
        LegacyHA["Existing HA Instance /<br/>3,000+ Python Integrations"]
    end

    Web & Mobile & CLI -->|Versioned HTTP/SSE/WS| API
    MCPClient -->|MCP Streamable HTTP/WS| API
    CodeMode -->|Confined Tool Calls| API
    API --> Kernel
    Kernel <--> Store
    Kernel <--> Auto
    Kernel <-->|WIT Component ABI| WASM
    Kernel <-->|Protobuf / UDS / mTLS| Sidecar
    Kernel <-->|Protobuf / UDS| HABridge
    WASM --> Cloud
    Sidecar --> LocalHW
    HABridge --> LegacyHA
```

### 6.2 Microkernel Internals & Crate Dependency DAG

Following OpenCode's strict layer discipline (`packages/client/test/import-boundaries.test.ts`), Totem's Cargo workspace enforces a one-way dependency DAG so clients, SDKs, and plugin toolkits never transitively pull in server or storage internals.

*(Rendered & verified: [`diagrams/02-core-internals.svg`](./diagrams/02-core-internals.svg))*

```mermaid
flowchart LR
    subgraph Contracts["Pure Schema & Protocol Crates (No Runtime Deps)"]
        Schema["totem-schema<br/>Primitives · Events · Policies · Errors"]
        Proto["totem-protocol<br/>OpenAPI 3.1 · gRPC/Proto · WIT IDL"]
        Schema --> Proto
    end

    subgraph Clients["Client & SDK Crates (Never Import Core/Server)"]
        Codegen["totem-codegen<br/>SDK · CLI · MCP · CodeMode Gen"]
        Client["totem-client<br/>Typed HTTP/SSE/WS Client"]
        UIKit["totem-ui-plugin<br/>Client Panel & Slot SDK"]
        Proto --> Codegen
        Codegen --> Client
        Schema --> Client
        Client --> UIKit
    end

    subgraph Kernel["totem-core (Rust Microkernel)"]
        Graph["Node/Capability/Edge<br/>In-Memory Graph"]
        Bus["Dual Event Bus<br/>(Durable Log + Ephemeral PubSub)"]
        Policy["Policy Evaluator<br/>(Managed + Wildcard + Unattended)"]
        Dispatch["Command & Signal<br/>Dispatcher"]
        Stream["Stream Broker<br/>(Zero-Copy Pipes)"]
        Sup["Plugin Supervisor<br/>(Boot Order · Generations · Health)"]
        Host["PluginHost Trait<br/>(Scoped Transform & Runtime Hooks)"]

        Graph <--> Dispatch
        Policy --> Dispatch
        Dispatch --> Bus
        Host --> Graph
        Host --> Bus
        Host --> Dispatch
        Host --> Stream
        Sup --> Host
    end

    subgraph Builtins["Default Plugins (Same PluginHost Contract)"]
        PStore["storage-sqlite / history-ts"]
        PAuth["auth-local / audit-log"]
        PAPI["api-http / api-mcp / api-codemode"]
        PAuto["auto-declarative / auto-codemode"]
    end

    Schema --> Kernel
    Proto --> Kernel
    Host <--> PStore & PAuth & PAPI & PAuto
    Kernel --> SDK["totem-sdk<br/>(Composes Core + Server + Client)"]
    Client --> SDK
```

**What lives in `totem-core` (and nothing else):**
1. **In-Memory Property Graph & Capability Registry:** Concurrent `DashMap`/immutable-snapshot store (copy-on-write via `arc-swap` for lock-free reads) holding `Node`s, `Capability` schemas/instances, `Signal`s, `Edge`s, and transform-derived views. Backed by whichever plugin binds `StoragePort`.
2. **Dual Event Bus:** Durable append-only log (monotonically sequenced per `aggregate_id`, atomic `commit` hook for materialized projections) + lock-free ephemeral broadcast channels with bounded per-subscriber buffers.
3. **Command & Signal Dispatcher:** Validates payloads against registered JSON Schema / Protobuf descriptors, evaluates `PolicyEngine`, executes ordered `RuntimeHook`s, routes to the owning plugin slot, and emits audit + state events.
4. **Stream Broker:** Establishes zero-copy / bounded-channel binary or structured-frame pipes between any producer plugin and consumer (another plugin, WebRTC/SSE API, or recording blob plugin).
5. **Policy Evaluator:** Evaluates layered wildcard rulesets (`Managed/Safety -> Hub -> User -> Session`), interactive `ask`/`reply` workflows, and `Unattended` settlement.
6. **Plugin Supervisor:** Manages plugin discovery, manifest signature & capability verification, ordered activation (`stage 0` ports -> `pre` -> user `packages` -> `post`), generation-preserving hot reload, liveness heartbeats, and crash backoff.

**How "no privileged built-in code path" actually works at boot:**
Core defines five narrow **Kernel Ports** (`StateStorePort`, `TimeSeriesPort`, `BlobStorePort`, `AuthPort`, `AuditSinkPort`) plus generic `Provider`, `ApiSurface`, and `Hook` registrations. During Stage-0 bootstrap, `totem.toml` names which plugins supply those ports (defaulting to bundled `storage-sqlite`, `history-sqlite-ts`, `blob-localfs`, `auth-local`, `audit-sqlite`, `api-http`, `api-mcp`, `api-codemode`, `std-traits`, `auto-declarative`). Swapping SQLite for Postgres, local auth for OIDC, or the built-in HTTP server for a custom transport requires **zero core changes**—only changing plugin configuration.

### 6.3 Plugin Runtime Comparison & Layered Answer

| Runtime Approach | Strengths | Weaknesses / Risks | Totem Verdict |
|---|---|---|---|
| **Dynamic Rust `cdylib` (`libloading` / `abi_stable`)** | Native speed; direct memory sharing. | Unstable Rust ABI (or heavy `abi_stable` boilerplate); **zero fault isolation** (a panic/segfault/OOM kills the entire home hub); OS/arch/compiler matrix nightmare; full ambient process privileges. | **REJECTED** for third-party plugins. Never load untrusted `cdylib` into the kernel process. |
| **Static-Linked Rust Crates (Tier 3)** | Zero serialization overhead; compile-time checked; single-binary distribution for defaults. | Requires recompiling the distribution to add/remove; shares process fault domain (mitigated by strict vetting + `catch_unwind`). | **Tier 3 — Optional packaging for vetted built-ins** (`storage-sqlite`, `api-http`, `auth-local`) implementing the *exact same* `PluginHost` trait. |
| **WASM Components — Wasmtime + WASI 0.2/0.3 + WIT (Tier 1)** | Strong linear-memory sandbox; capability-based security (no ambient fs/net/env); deterministic CPU fuel/epoch preemption & memory limits; cross-language (Rust, Go, TS, Python); portable single `.wasm` artifact across ARM64/x86_64/macOS/Linux; millisecond hot reload. | No raw USB/serial/BLE/CAN syscalls; heavier native C/C++ stacks (FFmpeg, CPython extensions) don't compile cleanly; WASI 0.3 native async streams still maturing in 2026. | **Tier 1 (DEFAULT)** for ~90% of plugins: cloud APIs, calendars, finance, weather, vehicles (REST/WS), LLM providers, schema packs, automations, UI logic, community plugins. |
| **Out-of-Process Sidecars over Wire Protocol — gRPC/Protobuf over UDS/stdio/mTLS (Tier 2)** | Full OS process isolation (cgroups, `seccomp`, Seatbelt, unprivileged UID); raw hardware access (USB Zigbee/Thread, BLE HCI, CAN, V4L2 cameras); any language/runtime (**CPython HA bridge**, Node, Rust, Go); independent crash recovery; extends transparently across LAN/WAN to remote edge nodes! | Higher IPC latency (~50–200 µs over UDS) and memory overhead (~5–40 MB per process) vs. WASM (~1–3 MB). | **Tier 2** for hardware/radio drivers, heavy native media/AI stacks, remote `totem-edge` nodes, and the **Home Assistant Python Bridge**. |

*(Rendered & verified: [`diagrams/03-plugin-runtime-layers.svg`](./diagrams/03-plugin-runtime-layers.svg))*

```mermaid
flowchart TB
    Sup["Plugin Supervisor & Registry<br/>(Manifest Verification · Capability Grants · Hot-Reload Generations)"]
    Host["Uniform PluginHost Contract<br/>(Transform Hooks · Runtime Hooks · Bus · Dispatch · Streams · Ports)"]
    Sup --> Host

    subgraph T3["Tier 3: Static-Linked Rust Crates (Distribution Built-ins)"]
        direction LR
        T3A["storage-sqlite"]
        T3B["api-http & api-mcp"]
        T3C["auth-local & std-traits"]
        T3Note["Zero FFI overhead · Compiled in · Same trait boundary"]
    end

    subgraph T1["Tier 1 (Default): WASM Components (Wasmtime + WASI 0.2/0.3 + WIT)"]
        direction LR
        T1A["plugin-weather.wasm"]
        T1B["plugin-bank-simplefin.wasm"]
        T1C["plugin-smartcar.wasm"]
        T1D["auto-codemode.wasm"]
        T1Note["Memory-safe · Fuel/Epoch CPU caps · Capability-only WIT imports · Instant hot-reload"]
    end

    subgraph T2["Tier 2: Out-of-Process Sidecars (gRPC/Protobuf over UDS · stdio · mTLS TCP)"]
        direction LR
        T2A["driver-zigbee (Rust/USB)"]
        T2B["driver-matter (rs-matter)"]
        T2C["bridge-ha-python (Python uv venv)"]
        T2D["edge-node-garage (Remote QUIC)"]
        T2Note["OS sandbox (seccomp/cgroups) · Raw HW/USB/BLE · Any language · Independent crash restart"]
    end

    Host <-->|Direct Rust Trait| T3
    Host <-->|WIT Component Bindings| T1
    Host <-->|Totem Wire Protocol v1| T2
```

### 6.4 Concrete Contract Sketches

#### A. Rust `Plugin` & `PluginHost` Trait Sketch (Canonical Internal Contract)

```rust
use async_trait::async_trait;
use serde_json::Value;

/// Every plugin (Tier 1 WASM adapter, Tier 2 Wire adapter, or Tier 3 static crate)
/// interacts with Totem exclusively through this scoped host handle.
#[async_trait]
pub trait PluginHost: Send + Sync {
    fn plugin_id(&self) -> &PluginId;
    fn generation(&self) -> &GenerationRev;

    // 1. Transform hooks: synchronous immutable registry derivation (OpenCode pattern)
    async fn register_capability_transform(
        &self,
        f: Box<dyn Fn(&mut CapabilityRegistryEditor) + Send + Sync>,
    ) -> Result<RegistrationGuard, HostError>;

    // 2. Runtime hooks: ordered live interception (pre/post command, signal transform)
    async fn register_command_hook(
        &self,
        selector: HookSelector,
        hook: Arc<dyn CommandHook>,
    ) -> Result<RegistrationGuard, HostError>;

    // 3. Graph & Twin mutations (scoped to capabilities owned/granted to this plugin)
    async fn upsert_node(&self, node: NodeSpec) -> Result<NodeId, HostError>;
    async fn attach_capability(&self, node: &NodeId, slot: &str, cap: CapabilityBind) -> Result<(), HostError>;
    async fn upsert_edge(&self, edge: EdgeSpec) -> Result<(), HostError>;
    async fn report_signals(&self, batch: Vec<SignalReport>) -> Result<(), HostError>;

    // 4. Event Bus & Streams
    async fn publish_event(&self, event: EventDraft) -> Result<EventId, HostError>;
    async fn subscribe_events(&self, filter: EventFilter) -> Result<EventStream, HostError>;
    async fn open_stream(&self, target: StreamAddress) -> Result<StreamChannel, HostError>;

    // 5. Command dispatch (runs through PolicyEngine under plugin/delegated Principal)
    async fn invoke_command(&self, ctx: CallContext, req: CommandInvoke) -> Result<Value, DispatchError>;

    // 6. Kernel Port registration (Storage, TimeSeries, Blob, Auth, Audit, API Surface)
    async fn register_port(&self, port: KernelPort) -> Result<RegistrationGuard, HostError>;

    // 7. Scoped secrets (resolved via Vault plugin, never persisted raw)
    async fn resolve_secret(&self, cred_ref: &CredentialRef) -> Result<SecretLease, HostError>;
}

#[async_trait]
pub trait Plugin: Send + Sync {
    fn manifest(&self) -> &PluginManifest;
    /// Called inside a CancellationToken-bound scope; dropping the scope revokes all registrations.
    async fn activate(&self, host: Arc<dyn PluginHost>, config: Value) -> Result<(), PluginError>;
    async fn handle_command(&self, req: CommandRequest) -> Result<Value, CommandError>;
    async fn handle_setup_step(&self, step: SetupStepInput) -> Result<SetupStepOutput, PluginError>;
    async fn health(&self) -> HealthStatus;
}
```

#### B. WIT Contract Sketch for Tier-1 WASM Components (`totem:plugin@0.1.0`)

```wit
package totem:plugin@0.1.0;

interface types {
    type node-id = string;
    type json = string;

    enum liveness { online, degraded, offline, virtual }
    enum side-effect { read, mutate-local, mutate-physical, security-sensitive, financial, external-network }

    record signal-report {
        node: node-id,
        slot: string,
        signal: string,
        value-json: json,
        unit-ucum: option<string>,
        observed-ms: u64,
    }

    record command-request {
        request-id: string,
        node: node-id,
        slot: string,
        command: string,
        input-json: json,
        principal-id: string,
    }

    variant setup-result {
        form(json),         // JSON Schema form rendered by any client (Web/Mobile/CLI/Agent)
        oauth-redirect(string),
        complete(json),     // Validated config entry persisted by Core
        abort(string),
    }
}

interface host {
    use types.{node-id, json, signal-report};

    upsert-node: func(spec-json: json) -> result<node-id, string>;
    attach-capability: func(node: node-id, slot: string, cap-uri: string) -> result<_, string>;
    upsert-edge: func(src: node-id, rel: string, dst: node-id, attrs-json: json) -> result<_, string>;
    report-signals: func(reports: list<signal-report>) -> result<_, string>;
    publish-event: func(event-type: string, aggregate-id: string, durable: bool, payload-json: json) -> result<string, string>;
    invoke-command: func(node: node-id, slot: string, command: string, input-json: json) -> result<json, string>;
    read-secret: func(cred-ref: string) -> result<string, string>;
    log: func(level: string, msg: string, fields-json: json);
}

world provider-plugin {
    // Only imported capabilities declared in plugin.toml are linked by Wasmtime.
    // Standard WASI HTTP/clocks are conditionally linked only if granted.
    import host;
    import wasi:clocks/wall-clock@0.2.3;
    import wasi:http/outgoing-handler@0.2.3;

    export activate: func(config-json: string) -> result<_, string>;
    export deactivate: func() -> result<_, string>;
    export handle-command: func(req: types.command-request) -> result<string, string>;
    export handle-event: func(event-json: string) -> result<_, string>;
    export handle-setup-step: func(step-id: string, input-json: string) -> result<types.setup-result, string>;
    export health: func() -> result<string, string>;
}
```

#### C. Protobuf Wire Protocol Sketch for Tier-2 Sidecars (`totem.plugin.v1`)

```protobuf
syntax = "proto3";
package totem.plugin.v1;

// Bidirectional multiplexed channel over UDS, stdio, or mTLS gRPC/QUIC.
service PluginHostBridge {
  rpc Attach(stream PluginFrame) returns (stream HostFrame);
  rpc OpenStream(stream StreamChunk) returns (stream StreamChunk); // High-rate video/audio/radio/CAN
}

message PluginFrame {
  string correlation_id = 1;
  oneof body {
    Hello hello = 2;                     // Manifest, signed digest, runtime version
    UpsertNode upsert_node = 3;
    AttachCapability attach_capability = 4;
    UpsertEdge upsert_edge = 5;
    SignalReportBatch report_signals = 6;
    PublishEvent publish_event = 7;
    CommandResult command_result = 8;
    SetupStepResult setup_result = 9;
    HeartbeatAck heartbeat_ack = 10;
  }
}

message HostFrame {
  string correlation_id = 1;
  oneof body {
    Activate activate = 2;               // Scoped token, granted capabilities, config JSON
    CommandInvoke invoke_command = 3;    // Verified by PolicyEngine before crossing wire
    EventDelivery event_delivery = 4;    // Subscribed bus events
    SetupStepInvoke setup_step = 5;
    Heartbeat heartbeat = 6;
    DrainAndShutdown shutdown = 7;
  }
}
```

### 6.5 Operational Lifecycle: Isolation, Versioning, Hot Reload, Crash Recovery & Registry

- **Capability Manifests (`plugin.toml`):** Every plugin declares its exact permissions: `network_egress` (host/port allowlist), `hardware` (USB VID:PID, serial glob, BLE UUIDs), `graph_scopes` (read/write capability URIs), `secrets` (named `CredentialRef` slots), and `resource_limits` (WASM memory MB, fuel/epoch ms per invocation; Tier-2 cgroup RAM/CPU quotas). Users review and grant permissions once at install time; changes on upgrade require re-approval.
- **Versioning:** Core API, WIT worlds, and Protobuf packages follow strict SemVer with N-1 major-version shim compatibility. Capabilities are versioned by URI (`std.dimmer@1`, `std.dimmer@2`) so nodes can advertise both during migration.
- **Hot Reload with Generation Retention:** Directly adopting OpenCode's `PluginSupervisor` (`packages/core/src/plugin/supervisor.ts`), upgrading a plugin loads generation `N+1` in parallel, validates its manifest and activation health, atomically swaps route ownership, and drops generation `N`'s scope (auto-cleaning stale hooks/timers). If `N+1` fails activation, generation `N` keeps running uninterrupted and the failure is surfaced in plugin diagnostics.
- **Crash Recovery & Liveness:** If a WASM component traps (out-of-fuel, panic) or a Tier-2 sidecar exits, the Supervisor isolates the fault, marks all capabilities owned by that plugin as `liveness = degraded/offline` (emitting `node.liveness_changed`), and restarts with exponential backoff + circuit breaker (tripping to `failed` after 5 crashes in 60s). Zero impact on Core or sibling plugins.
- **Distribution, Signing & Quality Scale:** Plugins publish as **OCI artifacts** (standard container/WASM registries like GHCR, or self-hosted mirrors) containing the `.wasm` or multi-arch sidecar binary, `plugin.toml`, UI bundle, SBOM, and **Ed25519 / Sigstore Cosign** signatures verified against trusted publisher keys before load. A Totem Quality Scale (mirroring HA's Bronze–Platinum) is computed automatically by registry CI (schema conformance, deterministic tests, Tier-1 sandboxing, offline recovery, setup-flow coverage).

---

## 7. The Home Assistant Compatibility Bridge

A Home Assistant successor cannot ask users to abandon 3,000+ working integrations on day one. Totem treats HA compatibility as **standard Tier-2 provider plugins**—zero HA concepts leak into `totem-core`.

*(Rendered & verified: [`diagrams/06-ha-bridge.svg`](./diagrams/06-ha-bridge.svg))*

```mermaid
flowchart TB
    Core["Totem Core<br/>(PluginHost via Wire Protocol v1)"]

    subgraph ModeA["Mode A: Remote HA Bridge (bridge-ha-remote)"]
        direction TB
        WSClient["Rust HA WebSocket + REST Client<br/>(/api/websocket · /api/states · registries)"]
        MapperA["Declarative Mapper<br/>Area/Floor -> Node+Edge<br/>Device -> Node<br/>Entity -> Capability+Signals<br/>Service -> Command"]
        WSClient <--> MapperA
    end

    subgraph ModeB["Mode B: Embedded Python Bridge (bridge-ha-python)"]
        direction TB
        Coord["Bridge Coordinator (Rust)<br/>Spawns Isolated Workers per Integration Group"]
        subgraph Worker1["Worker A (uv venv: tuya/pycryptodome v3)"]
            Shim1["Totem-Hass Python Shim<br/>(EventBus · StateMachine · ConfigEntries · Coordinator)"]
            Comp1["Unmodified HA / HACS<br/>custom_components/foo"]
            Shim1 <--> Comp1
        end
        subgraph Worker2["Worker B (uv venv: legacy aiohttp v2)"]
            Shim2["Totem-Hass Python Shim"]
            Comp2["Unmodified HA<br/>components/bar"]
            Shim2 <--> Comp2
        end
        Coord <-->|UDS Protobuf| Worker1
        Coord <-->|UDS Protobuf| Worker2
    end

    Core <-->|Standard Provider Contract| ModeA
    Core <-->|Standard Provider Contract| ModeB
    WSClient <-->|Existing LAN/WAN HA| ExistingHA["Existing Home Assistant Instance"]
    Comp1 --> DevicesA["Devices & Cloud APIs"]
    Comp2 --> DevicesB["Devices & Cloud APIs"]
```

### 7.1 Dual-Mode Bridge Architecture

1. **Mode A — Remote HA Instance Bridge (`bridge-ha-remote`, Rust Tier-2):**
   - Connects to an existing Home Assistant instance over `/api/websocket` and `/api/` using a Long-Lived Access Token.
   - Mirrors the entire HA registry graph (Floors, Areas, Devices, Entities, Services) into Totem in seconds, keeping bidirectional live sync via `subscribe_events(state_changed)` and `call_service`.
   - Enables a **zero-downtime "strangler fig" migration**: users run Totem alongside HA, build automations/MCP/dashboards in Totem immediately, and migrate protocols one by one (e.g., move Zigbee or Matter to native Totem plugins) while shrinking HA until it can be turned off.
2. **Mode B — Embedded Unmodified HA Python Runtime (`bridge-ha-python`, Rust coordinator + Python workers):**
   - Runs unmodified HA core integrations or HACS `custom_components/<domain>` *without running Home Assistant Core*.
   - **Solves HA's two worst bugs by design:**
     - **Dependency isolation:** The Rust coordinator reads each integration's `manifest.json` `requirements` and provisions an isolated Python environment via `uv` per integration (or per dependency-compatible cohort). Two integrations needing incompatible `pydantic` or `aiohttp` versions run cleanly in separate worker processes.
     - **Fault/GIL isolation:** A blocking synchronous call or memory leak in one Python integration stalls *only its own worker*, never Totem Core, the UI, or native Rust/WASM plugins.
   - **The `Totem-Hass` Python Shim:** Each worker runs a thin Python library implementing the public `homeassistant` API surface (`HomeAssistant`, `EventBus`, `StateMachine`, `ServiceRegistry`, `ConfigEntries`, `DataUpdateCoordinator`, entity base classes `LightEntity`/`SensorEntity`/`ClimateEntity`/etc., registry stubs, and an injected `aiohttp.ClientSession`) backed by Protobuf IPC over UDS to the Rust coordinator.

### 7.2 Concrete Mapping: Home Assistant -> Totem Primitives

| Home Assistant Construct | Totem Primitive Mapping |
|---|---|
| `Floor` / `Area` | `Node` with `std.spatial.container@1` + `Edge(located_in)` (`Area -> Floor -> Home`) |
| `Device` (with `identifiers`, `connections`, `via_device`) | `Node` (identity keys preserved for cross-plugin fusion!) + `Edge(paired_via)` + `Edge(located_in -> Area)` |
| `Entity` on a `Device` (e.g. `light.kitchen`, `sensor.kitchen_temp`) | Slotted `Capability` on the Device `Node` (e.g. `light` -> `std.power@1` + `std.dimmer@1` + `std.color@1`; `sensor(temperature)` -> `std.thermal@1`; unmapped domains -> `ha.legacy.<domain>@1` fallback capability!) |
| Standalone `Entity` (no `device_info`) | Standalone `Node` with corresponding `Capability` slot |
| `State.state` + `State.attributes` | Typed `Signal`s (string states parsed to bool/float/enum + UCUM units where `device_class`/`unit_of_measurement` are known; raw attributes preserved under `ha.extra_attrs` signal) |
| `Service` / `Action` (`domain.service`) | `Command` on the mapped `Capability` (with `side_effect_class` inferred from domain: `lock`/`alarm_control_panel` -> `security_sensitive`) |
| `ConfigFlow` / `OptionsFlow` (Voluptuous) | Translated mechanically to JSON Schema steps in Totem's `SetupFlow` wizard |
| `Camera` / `Assist` audio | `Stream` (`video/h264` or `image/jpeg` MJPEG proxy; `audio/pcm`) |
| `Event` (`zha_event`, `zwave_js_notification`, etc.) | `Event` on Totem Bus (`ha.event.<type>`) |

### 7.3 Explicit Limits & Honest Boundaries

1. **Private Core Coupling:** Integrations that monkey-patch `homeassistant.core`, import private internals (`homeassistant.components.frontend`, `recorder.get_instance`, `http.HomeAssistantView`), or expect direct SQLAlchemy access to HA's Recorder DB will **not** run in Mode B without patching. (Mode A remains available as a fallback.)
2. **Supervisor / HAOS Add-on Coupling:** Integrations relying on `hassio` discovery or Supervisor APIs (e.g., Matter Server add-on, Z-Wave JS add-on) should instead run their protocol daemon directly as a Totem Tier-2 sidecar—or use native Rust plugins (`rs-matter`, native Z-Wave/Zigbee)—rather than emulating HAOS Supervisor.
3. **Custom Lovelace Frontend Cards:** HACS frontend JS cards depend on HA's Polymer/Lit frontend and `hass` JS object; they do not translate natively to Totem UI widgets (an optional sandboxed iframe compatibility panel can host simple cards when Mode A is active, but native migration is expected).
4. **CPython Runtime Ceiling:** Inside any Mode B worker, CPython's GIL and `asyncio` blocking rules still apply to that specific worker. Mode B guarantees *compatibility and isolation*, creating a smooth runway to replace hot-path integrations with Tier-1 WASM or Tier-2 Rust plugins over time.

---

## 8. API, MCP, CLI, Code Mode & Client Extensibility

### 8.1 Single Schema-First API (`totem-protocol`)

Directly mirroring OpenCode's `packages/protocol/src/api.ts` + `packages/client/script/generate.ts`:

- **Canonical Contract:** Every REST endpoint, SSE event frame, WebSocket RPC message, and gRPC service is defined once in `totem-protocol`, generating:
  - Stabilized `openapi.json` (versioned `/api/v1/...`, plus `/api/v1/experimental/...`)
  - Generated **typed SDKs** (`totem-client-rs`, `@totem/client` TypeScript Promise + Reactive signals, Python, Swift/Kotlin) with zero dependency on `totem-core`
  - Embedded **`totem-sdk`** wrapping an in-process server instance behind the identical client trait
- **Event Streaming (`api-http` plugin):** `GET /api/v1/events` (SSE) and `/api/v1/ws` (WebSocket) stream filtered bus events with:
  - Initial `server.connected` handshake frame + `Last-Event-ID` cursor resume from the durable event log
  - Bounded per-subscriber drop/overflow queues (`capacity = 4_096`, mirroring OpenCode's `EventFeed`) so stalled mobile clients are evicted cleanly rather than backpressuring Core
  - Client-side `SharedEvents` multiplexer guaranteeing every local subscriber sees `server.connected` on reconnect to trigger state reconciliation

### 8.2 Agent-First Surfaces (MCP + CLI + Code Mode)

All three agent surfaces are plugins compiled from the same live schema + capability registry:

1. **MCP Server (`api-mcp` plugin — Streamable HTTP & stdio):**
   - **Dynamic Discovery Tools:** `totem_search_nodes`, `totem_query_graph`, `totem_describe_capability`, `totem_query_history`, `totem_list_plugins`.
   - **Action Tools:** `totem_invoke_command` (schema-validated, supports `dry_run: true`) plus optional policy-filtered direct typed tools per capability for simple agents.
   - **Authoring Tools:** `totem_automation_draft`, `totem_automation_simulate` (replays historical events!), `totem_automation_deploy`, `totem_plugin_scaffold`.
   - **MCP Resources & Subscriptions:** `totem://graph/summary`, `totem://node/{id}`, `totem://capability/{uri}`, `totem://audit/recent`, with live `resources/subscribe` backed by the Event Bus.
   - **Reverse Client-MCP (mirroring `packages/client/src/mcp.ts`):** Edge apps, browsers, or companion devices can connect *outbound* over WebSocket to expose local tools to Totem agents without running a listening server.
2. **CLI (`totem-cli`):**
   - Thin client over `totem-client-rs`.
   - **Agent-ergonomic stdout/stderr contract** (inspired by `mat`): every subcommand supports `--json` (default when stdout is not a TTY), emitting exactly one structured JSON object per command with deterministic error codes and diagnostics on stderr.
   - **Raw OpenAPI escape hatch:** `totem api <operationId> --param ...` (mirroring OpenCode's `packages/cli/src/commands/handlers/api.ts`), so every new or experimental endpoint is immediately scriptable before a dedicated subcommand exists.
3. **Code Mode (`api-codemode` plugin):**
   - Directly modeled on OpenCode's `packages/codemode` (`src/openapi/index.ts`, `packages/core/src/codemode/tool.ts`, `packages/core/src/codemode/catalog.ts`).
   - Embeds a confined JS runtime (QuickJS-NG / Boa inside a Wasmtime or isolated thread sandbox—zero ambient filesystem, network, or timers) exposing:
     - `tools`: dynamically synthesized from `totem-protocol`'s OpenAPI spec + currently installed Capability schemas!
     - `search(query)`: progressive catalog discovery paired with a token-budgeted inline summary (e.g., `INLINE_BUDGET = 2_000` tokens) so a hub with 500 nodes and 80 capabilities never blows out an agent's context window.
     - `Promise.allSettled` concurrency for multi-node queries/actions in a single round-trip.
   - Every call inside a Code Mode script passes through the exact same `PolicyEngine` and `AuditSink` under the caller's `Principal`.

### 8.3 Client Extensibility (Web, Desktop, Mobile, TUI)

Mirroring OpenCode's unified plugin model (`packages/plugin/src/gui/`, `packages/plugin/src/tui/`, `packages/tui/src/component/panel-host.tsx`):

- **Two-Layer UI Contribution Model:**
  1. **Declarative SDUI (Server-Driven UI) Descriptors:** Every Capability schema and Plugin can publish compact JSON view descriptors (controls, gauges, forms, lists, charts) that render natively on iOS/Android, Web, Desktop, and TUI with zero untrusted JS execution.
  2. **Sandboxed Custom Panel Bundles:** For rich custom views (e.g., 3D printer bed mesh visualizer, robot LIDAR map, floorplan editor, Node-RED canvas), a plugin package includes an optional `./ui` ESM bundle loaded inside a **sandboxed iframe / ShadowRealm** communicating over a typed `MessagePort` RPC bridge to the host client.
- **Named Slots & Namespace Isolation:** Client apps expose declarative slots (`dashboard.card`, `node.detail`, `capability.control`, `sidebar.nav`, `command.palette`, `settings.panel`). Every command, route, store key, and panel ID is automatically prefixed by the host with `<plugin-id>.` (preventing collisions).
- **No Privileged Built-in UI:** The built-in Dashboard, History Explorer, Graph Inspector, Automation Editor, and Plugin Store are registered via the exact same client plugin host (`compose()`) as third-party panels.

---

## 9. Security, Permissions & Audit

1. **Pluggable Identity (`AuthPort`):**
   - `Principal` kinds: `Human`, `Agent`, `Plugin`, `EdgeNode`, `Automation`.
   - Default `auth-local` plugin supports Passkeys/WebAuthn, Argon2id passwords, short-lived JWT/opaque bearer tokens for agents, and mTLS client certificates for `totem-edge` nodes. Swappable for `auth-oidc` (Authelia, Authentik, Tailscale WhoIs, Google).
2. **Layered Non-Overridable Policy Engine (OpenCode `ConfigManaged` + `Permission` model):**
   - Rules have the shape `{ tier, principal_glob, action_glob, resource_glob, side_effect_class?, effect: allow | deny | ask }`.
   - **Precedence:**
     1. **Tier 0 — Owner/Safety Policy (file/hardware-backed, read-only to API/agents):** Evaluated *first*. Explicit `deny` or mandatory `ask` (e.g., `side_effect_class == financial` or `action == command:std.lock@1:unlock`) can **never** be overridden by lower tiers, plugins, or agent sessions.
     2. **Tier 1 — Hub / Household Policies:** Per-user, per-room, per-agent profiles (e.g., "Claude can read all signals and control lighting/climate, must `ask` for locks/garage doors, `deny` bank transfers").
     3. **Tier 2 — Session / Saved Grants:** Ephemeral `once` or persistent `always` grants created when a human replies to an `ask` prompt.
   - **Interactive Approval Flow:** When `evaluate()` returns `ask`, Core publishes `permission.asked` on the Event Bus. Mobile/Desktop clients render an approve/reject notification (with human-readable action summary, target node, caller principal, and TTL). Human replies `once`, `always`, or `reject`.
   - **`Unattended` Mode:** Automations, schedules, and headless background agents run with an `Unattended` context tag: any action whose policy resolves to `ask` immediately fails closed to `deny` (emitting `permission.denied_unattended`) instead of hanging or silently escalating.
3. **Scoped Secret Vault (`SecretPort`):**
   - Credentials live in an encrypted vault plugin (`vault-local-age` / OS Keychain / Deadbolt / HashiCorp Vault).
   - Plugins receive opaque `CredentialRef` IDs and can only resolve secrets explicitly bound to their `plugin_id` in config. Secrets are never returned by Graph/State APIs, MCP resources, or logs (automatic redaction middleware).
4. **Tamper-Evident Audit Log (`AuditSinkPort`):**
   - Every command invocation, policy decision, human approval reply, config/policy change, and plugin install/reload appends a hash-chained durable audit record: `(timestamp, actor_principal, on_behalf_of, correlation_id, action, target_node, input_sha256, policy_rule_id, decision, outcome)`.

---

## 10. Persistence & History (as Plugins)

Home Assistant's Recorder bottlenecks because operational metadata, live state changes, and multi-year history contend on one SQLite write lock. Totem splits persistence into **three independent Kernel Ports**, each backed by a swappable plugin:

| Port | Responsibility | Default Built-in Plugin | Scale-Out Swap-In Plugins |
|---|---|---|---|
| **`StateStorePort`** | Durable event log (per-aggregate `seq`), transactional read projections (Nodes, Capabilities, Edges, Config Entries, Policies, Plugin Generations, Audit Log). Uses atomic `commit` callbacks with durable event appends (mirroring OpenCode's `packages/core/src/bus.ts`). | `storage-sqlite` (SQLite WAL mode, dedicated single writer task, concurrent readers, zero external deps). | `storage-postgres` (HA/multi-hub setups). |
| **`TimeSeriesPort`** | Asynchronous, batched ingestion of `signal.changed` events, configurable per-capability retention policies (e.g., 30d raw + 5m/1h/1d rollups kept forever), range/aggregation queries. Never blocks live command dispatch. | `history-sqlite-ts` (separate SQLite DB file with time-partitioned tables & background rollup compactor). | `history-timescaledb`, `history-victoriametrics`, `history-influxdb`, `history-duckdb`. |
| **`BlobStorePort`** | Content-addressed binary storage for camera recordings/snapshots, 3D printer G-code & timelapses, plugin OCI caches, and encrypted snapshots/backups. | `blob-localfs` (content-addressed directory with quota pruning). | `blob-s3` (S3/R2/MinIO). |

---

## 11. Automation Engine (as a Plugin)

`totem-core` contains **zero automation logic**. An automation engine is simply a plugin that subscribes to the Event Bus, evaluates triggers/conditions, and invokes Commands through the Policy Engine (typically under an `Automation` principal with `Unattended` rulesets).

Because the engine is a plugin, multiple authoring paradigms coexist natively:

1. **`auto-declarative` (ships in box):**
   - YAML/JSON DAGs (`triggers -> guards -> steps -> retries/compensations`) with **durable execution state** stored via `StateStorePort`.
   - **Solves a major HA pain point:** If the hub reboots 12 minutes into a 30-minute timer or `wait_for_signal`, the durable workflow resumes at the exact remaining deadline upon restart.
   - Shareable parameterized templates (Blueprint equivalent) typed directly against Capability URIs (`std.motion@1` + `std.dimmer@1`), so a template works on *any* node implementing those capabilities.
2. **`auto-codemode` (ships in box — primary agent authoring target):**
   - Reactive TypeScript/JavaScript automations executed inside the confined Code Mode sandbox, triggered by declarative event subscriptions (`on("signal.changed", { capability: "std.battery@1" }, async (ctx) => { ... })`).
   - Dramatically easier for LLMs and developers to write, compose, and unit-test than deeply nested Jinja2-in-YAML.
3. **`auto-wasm` (optional):** Compiled Rust/Go/TS high-frequency control loops (e.g., PID thermostat or solar battery arbitrage at sub-second intervals).
4. **`auto-visual` / `auto-nodered` (optional):** Visual flow-graph UI plugin + runtime.

**Deterministic Dry-Run & Historical Replay:**
Every automation plugin supports a `simulate(window)` action: Core spins up an isolated shadow dispatcher fed by the last *N* days of real durable events and `TimeSeriesPort` samples. Commands emitted by the candidate automation are intercepted and logged as *simulated intents* instead of hitting hardware, giving humans and AI agents an exact preview ("Over the last 7 days, this rule would have fired 6 times and saved $4.20") before activation.

---

## 12. Deployment Topologies

*(Rendered & verified: [`diagrams/07-deployment-topologies.svg`](./diagrams/07-deployment-topologies.svg))*

```mermaid
flowchart TB
    subgraph T1["Topology 1: Single Box (Pi 5 / Mini PC / Mac)"]
        SB_Bin["totem-server binary<br/>(Core + Static Built-ins + Wasmtime)"]
        SB_DB["Local SQLite + TS DB"]
        SB_Side["Local Tier-2 Sidecars (UDS)<br/>Zigbee · Matter · HA Python Bridge"]
        SB_Bin <--> SB_DB
        SB_Bin <--> SB_Side
    end

    subgraph T2["Topology 2: Hub + Edge Mesh"]
        Hub["Central Totem Hub<br/>(Core · Graph · Policy · History · UI)"]
        Edge1["totem-edge (Garage Pi)<br/>OBD-II CAN · Garage Relay · Camera"]
        Edge2["totem-edge (Workshop)<br/>3D Printer · Zigbee Radio · Local Fallback Rules"]
        Hub <-->|mTLS gRPC / QUIC over LAN or WireGuard| Edge1
        Hub <-->|mTLS gRPC / QUIC| Edge2
    end

    subgraph T3["Topology 3: Outbound Cloud Relay (Zero Open Ports)"]
        HomeHub["Home Totem Hub<br/>(relay-tunnel plugin)"]
        Relay["Stateless Cloud Relay<br/>(Opaque Encrypted Frames)"]
        RemoteClient["Remote Mobile App /<br/>Cloud AI Agent (MCP)"]
        HomeHub -->|Outbound QUIC / Noise Tunnel| Relay
        RemoteClient <-->|E2E Encrypted API/MCP| Relay
    end
```

1. **Topology 1 — Single Box (Default):**
   - One statically linked `totem-server` binary (ARM64/x86_64 Linux or macOS) embedding Core + Tier-3 built-ins + Wasmtime, backed by local SQLite files, spawning local Tier-2 sidecars over Unix Domain Sockets (`driver-zigbee`, `driver-matter`, `bridge-ha-python`).
   - Low footprint (~40–80 MB RSS before Python workers), sub-second cold boot, runs smoothly on a Raspberry Pi 5, Intel N100 mini PC, or Mac Mini.
2. **Topology 2 — Hub + Edge Nodes (Mesh):**
   - Because Tier-2 sidecars speak the **Totem Wire Protocol v1** over gRPC/QUIC, a remote `totem-edge` daemon (on a garage Pi, workshop box, or in-car computer) connects to the Central Hub over **mTLS** (LAN or WireGuard/Tailscale) and acts as a remote Tier-2 plugin host.
   - Local USB radios, BLE adapters, cameras, and OBD-II CAN interfaces project seamlessly into the Hub's graph.
   - **Partition resilience:** `totem-edge` caches local critical `auto-declarative` fallback rules (e.g., motion -> garage light, thermal runaway -> printer smart-plug cutoff) and buffers time-series samples locally during Hub disconnect, reconciling on reconnect.
3. **Topology 3 — Outbound Cloud Relay (Zero Open Ports):**
   - Optional `relay-tunnel` plugin establishes an **outbound-only** QUIC/Noise encrypted tunnel to a self-hosted or managed stateless relay.
   - Remote mobile apps and cloud AI agents (Claude/ChatGPT MCP) connect through the relay without port-forwarding or exposing the home LAN.
   - Supports end-to-end encryption (Noise IK / mTLS) so the relay routes only opaque ciphertext frames and can never inspect home state or credentials.

---

## 13. Worked End-to-End Examples

### 13.1 Example 1: Commissioning & Controlling a Zigbee Bulb

1. **USB Radio Discovery:** User plugs a Sonoff/SkyConnect Zigbee dongle into the hub. `driver-zigbee` (Tier-2 Rust sidecar granted `hardware = ["usb:0x10c4:0xea60"]`) opens the serial port, registers `node.zigbee_usb` with `std.radio.ieee802154@1`, and attaches an `attached_to -> node.hub_main` edge.
2. **Pairing:** From the mobile app or CLI (`totem cmd invoke node.zigbee_usb radio permit_join --duration 120`), the Policy Engine approves the command; `driver-zigbee` opens Zigbee network join.
3. **Node & Capability Registration:** A Hue bulb joins. `driver-zigbee` interviews ZCL clusters (`0x0006 OnOff`, `0x0008 LevelControl`, `0x0300 ColorControl`) and calls `UpsertNode(node.bulb_kitchen_1)`, `AttachCapability(std.power@1, std.dimmer@1, std.color@1)`, and `UpsertEdge(node.bulb_kitchen_1, paired_via, node.zigbee_usb)`.
4. **Spatial Placement:** User drags the bulb into Kitchen in the UI -> creates `Edge(node.bulb_kitchen_1, located_in, node.kitchen)`.
5. **Control & Live Fan-out:** Any client, automation, or agent invokes `dimmer.set(0.4)` -> Policy check -> `driver-zigbee` sends ZCL `MoveToLevelWithOnOff` -> bulb ACKs -> `driver-zigbee` emits `SignalReport` -> Core atomically updates Graph + durable `signal.changed` event -> fans out to SSE clients, `history-sqlite-ts`, and subscribed automations.

### 13.2 Example 2: A Car Fused Across Two Independent Plugins

1. **Cloud Plugin (Tier 1 WASM):** User installs `plugin-smartcar.wasm` and completes its OAuth2 `SetupFlow`. The token is stored in `vault-local-age` as `cred.smartcar_alex`. The WASM plugin registers `node.car_model_y` with canonical identity key `vin:7SAYGDEE...`, attaching slots `battery: std.battery@1`, `geo: std.geolocation@1`, `lock: std.lock@1`, `hvac: std.climate@1`, and `Edge(owned_by -> node.person_alex)`.
2. **Local Edge Plugin (Tier 2 Sidecar):** User puts a tiny `totem-edge` Raspberry Pi Zero / OBD-II dongle in the car. When the car pulls into the garage Wi-Fi, `driver-obd2` reads the VIN over CAN bus and calls `UpsertNode` with `vin:7SAYGDEE...`.
3. **Automatic Node Fusion:** Core matches the existing `node.car_model_y` by canonical `vin` key and attaches a *new* slot `diag: std.telemetry.obd2@1` (signals: cell voltage delta, 12V battery health, tire pressures; stream: `can_bus`) owned by `driver-obd2`, plus updates `Edge(parked_at -> node.garage)`.
4. **Unified Consumption:** Dashboards, history charts, and agents see **one coherent car Node** combining cloud controls and local diagnostics, while `lock.unlock` remains gated by Tier-0 policy (`security_sensitive -> ask`).

### 13.3 Example 3: AI Agent Turning On a Light & Authoring an Automation

#### Part A: Agent Turning On a Light (Request/Event Sequence)

*(Rendered & verified: [`diagrams/05-agent-light-sequence.svg`](./diagrams/05-agent-light-sequence.svg))*

```mermaid
sequenceDiagram
    autonumber
    actor Agent as AI Agent (MCP / Code Mode)
    participant API as api-mcp / api-codemode Plugin
    participant Policy as Policy Evaluator
    participant Human as Human Client (Push/App)
    participant Core as Core Dispatcher & Bus
    participant Driver as driver-zigbee (Tier-2 Sidecar)
    participant HW as Zigbee Stick & Bulb
    participant Store as storage-sqlite & history-ts

    Agent->>API: tools.graph.query({ rel: "located_in", dst: "room.kitchen", cap: "std.dimmer@1" })
    API->>Core: Graph Query (read-only)
    Core-->>API: [node.bulb_kitchen_1 (slots: power, dimmer)]
    API-->>Agent: Node list + command schema

    Agent->>API: tools.command.invoke(node.bulb_kitchen_1, "dimmer.set", { level: 0.4 })
    API->>Policy: evaluate(principal=agent.claude, action="command:std.dimmer@1:set", resource="node.bulb_kitchen_1")
    alt Effect == ask (interactive session)
        Policy->>Core: publish(permission.asked)
        Core-->>Human: SSE permission prompt
        Human->>Policy: reply(once)
    else Effect == allow
        Policy-->>API: Permitted
    end

    API->>Core: Dispatch Command + Audit Intent
    Core->>Store: Append durable command.dispatched + audit row
    Core->>Driver: gRPC InvokeCommand(bulb_kitchen_1, dimmer.set, 0.4)
    Driver->>HW: ZCL LevelControl MoveToLevelWithOnOff(102)
    HW-->>Driver: ZCL DefaultResponse OK + ReportAttributes(level=102, on=true)
    Driver->>Core: UpdateSignals(power.on=true, dimmer.level=0.4)
    Core->>Store: Atomic commit: Graph state + durable signal.changed (seq+1)
    Core-->>Store: Async fan-out to history-ts time-series plugin
    Core-->>Human: SSE signal.changed (bounded queue)
    Core-->>API: Command Result { ok: true, applied: 0.4 }
    API-->>Agent: Structured JSON tool result
```

#### Part B: Agent Authoring & Deploying an EV Smart-Charging Automation

1. **Discovery (Code Mode / MCP):** User tells their AI assistant: *"Charge my car to 80% during the cheapest overnight electricity hours, or 95% if I have a drive over 150 km on my calendar tomorrow."* The agent calls `execute` on `api-codemode`, runs `search("battery calendar tariff evse")`, and executes a single script querying the graph in parallel via `Promise.allSettled` to discover `node.car_model_y` (`std.battery@1`), `node.wall_connector` (`std.evse@1`), `node.tariff_home` (`std.tariff@1`), and `node.cal_personal` (`std.schedule@1`).
2. **Drafting:** The agent drafts an `auto-codemode` reactive script subscribed to `signal.changed` on `node.car_model_y` (`parked_at == node.garage`) and daily `20:00` schedule ticks, computing the target SoC from tomorrow's calendar locations and scheduling `evse.set_schedule` against the cheapest `std.tariff@1` windows.
3. **Historical Dry-Run Simulation:** The agent calls `tools.automation.simulate({ script, lookback: "7d" })`. Core replays 7 days of real calendar, car, and tariff history in a shadow bus and returns a structured simulation report (6 charge sessions, 1 boosted to 95% before Saturday's road trip, 0 policy violations).
4. **Policy-Gated Deployment:** The agent calls `tools.automation.create({ name, script, requested_scopes: ["command:std.evse@1:set_schedule", "command:std.notification@1:send"] })`. Because `automation.create` is `mutate_local` with `ask` policy for agents, Core emits `permission.asked` with the script diff, requested `Unattended` scopes, and simulation summary.
5. **Human Approval & Scoped Execution:** The user taps **Approve (once)** on their phone. Core activates the automation under its own `Principal(automation.ev_smart_charge)` with an `Unattended` policy restricted strictly to `std.evse@1:set_schedule` and `std.notification@1:send`—it cannot unlock the car, touch bank accounts, or widen its own permissions.

---

## 14. Risks & Open Questions

### Key Risks
1. **Capability Schema Fragmentation ("50 Light Traits"):** Removing hard-coded domains from Core shifts interoperability burden onto the `std-traits` schema pack. If community plugins invent bespoke capabilities instead of adopting standard URIs, dashboards and cross-device automations fragment. *Mitigation:* Publish a well-curated, versioned `std.*` capability registry with automated conformance tests and high Quality Scale scores only for standard-compliant plugins.
2. **WASI 0.2/0.3 Async & Streaming Ergonomics:** Wasmtime's Component Model is mature for request/response and WASI HTTP (`0.2`), while full native async/streaming (`0.3`) is still solidifying. Long-lived WebSocket/push cloud integrations in Tier-1 WASM may initially need host-provided `websocket`/`mqtt` WIT imports rather than raw sockets.
3. **HA Python Bridge Maintenance Surface:** Home Assistant Core evolves rapidly on monthly releases; maintaining 100% compatibility in the `Totem-Hass` Python shim for edge-case integrations could become a treadmill. *Mitigation:* Keep Mode A (Remote HA WS) as the guaranteed 100% escape hatch, target Mode B at the clean Bronze–Platinum public HA API (config entries + `DataUpdateCoordinator` + standard entity platforms), and prioritize native Tier-1/2 replacements for the top 50 integrations that cover ~80% of households.
4. **Graph UX Complexity for Non-Technical Users:** An ultra-generalized `Node/Capability/Edge` graph is paradise for engineers and AI agents, but home users still think in terms of "Rooms", "Lights", "Cars", and "People". *Mitigation:* Client UI plugins render friendly opinionated views ("Home -> Floor -> Room -> Devices") by querying standard `std.spatial.container@1` + `located_in` edges—hiding graph mechanics behind intuitive views while keeping the underlying substrate completely general.
5. **Multi-Plugin Conflict on Shared `Node`s:** When two plugins contribute to one `Node`, identity correlation bugs (e.g., reused MAC addresses or ambiguous serial numbers) could mis-merge distinct objects, or two plugins could fight over the same capability slot. *Mitigation:* Require strong namespaced identity keys (`vin:`, `ieee64:`, `serial+vendor:`), enforce single-owner exclusive locks per `(Node, Capability slot)`, and expose merge/split UI actions.

### Open Questions
1. **Wire Protocol Choice for Tier-2 (gRPC/Protobuf vs. Cap'n Proto / Custom Framed CBOR):** Protobuf/gRPC maximizes cross-language ecosystem support (Python, Go, Node, Rust, Swift) and pairs naturally with HTTP/2 & QUIC, at the cost of codegen heaviness vs. lightweight CBOR/JSON-RPC. Protobuf/gRPC is selected here; validate cold-start and binary-size overhead on low-end ARM SBCs.
2. **Code Mode Embedded JS Engine in Rust:** Should `api-codemode` embed `rquickjs` (QuickJS-NG in-process/WASM, tiny footprint, fast startup), `boa_engine` (pure Rust, zero C deps, slower), or a V8/Deno isolate (heavier RAM)? QuickJS-NG inside a Wasmtime sandbox (double isolation) is the strongest candidate, pending latency benchmarks.
3. **Edge Mesh Conflict Resolution & Event Ordering:** When a `totem-edge` node runs offline for 6 hours and mutates local devices while the Hub also receives cloud updates, should reconciliation use last-write-wins by HLC (Hybrid Logical Clock) per Signal, or explicit conflict events? Needs formal specification before Phase 4.

---

## 15. Phased Roadmap

| Phase | Target Scope | Concrete Exit Criteria |
|---|---|---|
| **Phase 0: Microkernel Foundation** | `totem-schema`, `totem-protocol` (OpenAPI + Protobuf), `totem-core` (Graph, Dual Bus, Dispatcher, Policy, Supervisor), Stage-0 Tier-3 plugins (`storage-sqlite`, `history-sqlite-ts`, `auth-local`, `api-http`, `std-traits`), generated `totem-client-rs` + `totem-cli`. | Single Rust binary boots in <200 ms, passes import-boundary CI checks, executes virtual node CRUD/commands/SSE resync via CLI and embedded `totem-sdk`. |
| **Phase 1: Layered Plugins & Agent Triad** | Tier-1 Wasmtime/WIT host (fuel/epoch caps + WASI HTTP), Tier-2 Wire Protocol UDS host, `api-mcp`, `api-codemode` (sandboxed JS + progressive catalog), `auto-declarative` (durable timers) + `auto-codemode` + dry-run replay. | External AI agent connects via MCP, discovers capabilities in Code Mode, simulates an automation against recorded events, gets mobile/CLI approval, and activates it; crashing a Tier-1 or Tier-2 plugin triggers clean recovery with zero Core interruption. |
| **Phase 2: Home Assistant Bridge** | `bridge-ha-remote` (Mode A WS/REST mirror) + `bridge-ha-python` (Mode B per-integration `uv` venv worker + `Totem-Hass` shim for Bronze–Platinum integrations). | Existing HA instance mirrors bidirectionally into Totem; top 25 pure-Python HA/HACS integrations run unmodified in isolated Mode B workers with conflicting pip deps cleanly separated. |
| **Phase 3: Flagship Native Plugins & Extensible Client** | Native Tier-2 `driver-matter` (`rs-matter`), `driver-zigbee`, `driver-mqtt`; Tier-1 WASM plugins for Calendar, SimpleFIN/Bank, Smartcar, Weather, Bambu/OctoPrint, OpenAI/Anthropic LLM; Web/Desktop/Mobile client with SDUI + sandboxed panel host. | Full household runs without HA for core radios + non-IoT domains (car, calendar, bank, 3D printer, LLM); third-party client UI panel renders inside a named slot with namespace isolation. |
| **Phase 4: Edge Mesh, Cloud Relay & Signed Registry** | `totem-edge` mTLS/QUIC federation with offline fallback rules, `relay-tunnel` zero-open-port E2E remote access, OCI plugin registry with Cosign/Ed25519 verification and automated Quality Scale CI. | Multi-node home + garage/workshop/car edge setup survives WAN/LAN partitions cleanly; remote mobile + cloud MCP agents operate over E2E relay; unsigned plugins rejected by default. |

---

## 16. Sources & References

### Home Assistant Official Docs & Issues
- Core Architecture: <https://developers.home-assistant.io/docs/architecture/core>
- Architecture Overview: <https://developers.home-assistant.io/docs/architecture_index>
- Core Source (`homeassistant/core.py`): <https://github.com/home-assistant/core/blob/dev/homeassistant/core.py>
- Integration Architecture & Manifest: <https://developers.home-assistant.io/docs/architecture_components/>, <https://developers.home-assistant.io/docs/creating_integration_manifest>
- Config Entries & Config Flow: <https://developers.home-assistant.io/docs/config_entries_index>, <https://developers.home-assistant.io/docs/core/integration/config_flow>
- Entity, Device & Area Registries: <https://developers.home-assistant.io/docs/core/entity>, <https://developers.home-assistant.io/docs/device_registry_index>, <https://developers.home-assistant.io/docs/area_registry_index>
- Data Fetching & `DataUpdateCoordinator`: <https://developers.home-assistant.io/docs/integration_fetching_data>
- Recorder & History: <https://www.home-assistant.io/integrations/recorder>, <https://www.home-assistant.io/integrations/history>
- WebSocket & REST APIs: <https://developers.home-assistant.io/docs/api/websocket>, <https://contributors.home-assistant.io/core/internals/rest-api>
- Supervisor, Matter, Z-Wave JS: <https://developers.home-assistant.io/docs/supervisor>, <https://www.home-assistant.io/integrations/matter>, <https://www.home-assistant.io/integrations/zwave_js/>
- HACS / 2026.11 Marketplace: <https://www.hacs.xyz/>
- Assist Pipelines, Conversation API & MCP Server: <https://developers.home-assistant.io/docs/voice/pipelines>, <https://developers.home-assistant.io/docs/intent_conversation_api>, <https://www.home-assistant.io/integrations/mcp_server>
- Integration Quality Scale: <https://developers.home-assistant.io/docs/core/integration-quality-scale/rules>
- Asyncio Blocking Operations & Thread Safety Pain Points: <https://developers.home-assistant.io/docs/asyncio_blocking_operations>, <https://developers.home-assistant.io/docs/asyncio_thread_safety>, [`home-assistant/core#167078`](https://github.com/home-assistant/core/issues/167078), [`home-assistant/core#170096`](https://github.com/home-assistant/core/issues/170096)

### Prior Art & Rust Plugin Runtimes
- openHAB Concepts: <https://www.openhab.org/docs/concepts/index.html>
- SmartThings Edge Architecture & Capabilities: <https://developer.smartthings.com/docs/devices/hub-connected/edge-architecture>
- Hubitat Developer Overview: <https://docs2.hubitat.com/en/developer/overview>
- Homey Apps SDK v3: <https://apps.developer.homey.app/the-basics/devices>, <https://apps.developer.homey.app/the-basics/flow>
- ioBroker Objects/States: <https://iobroker.github.io/dev-docs/concepts/01-objects>
- Node-RED Concepts: <https://nodered.org/docs/user-guide/concepts>
- Matter Data Model: <https://docs.silabs.com/matter/latest/matter-fundamentals-data-model>, <https://handbook.buildwithmatter.com/how-it-works/data-model>
- Rust Smart Home & Matter Efforts: [`aiyu-ayaan/Domus`](https://github.com/aiyu-ayaan/Domus), [`nogu3/mat`](https://github.com/nogu3/mat), [`matter-spec`](https://docs.rs/matter-spec/latest/matter_spec/)
- WebAssembly Component Model & Wasmtime: <https://component-model.bytecodealliance.org/running-components/wasmtime.html>, <https://docs.wasmtime.dev/api/wasmtime>

### OpenCode Codebase (`the OpenCode repo (github.com/anomalyco/opencode)`)
- Dependency & Experimental API rules: `AGENTS.md`, `packages/client/test/import-boundaries.test.ts`
- Schema-first API & Codegen: `packages/protocol/src/api.ts`, `packages/protocol/script/generate-openapi.ts`, `packages/client/script/generate.ts`, `packages/httpapi-codegen/src/index.ts`, `packages/sdk/src/promise.ts`
- Plugin Engine & Built-ins: `packages/plugin/src/effect/README.md`, `packages/plugin/src/effect/plugin.ts`, `packages/plugin/src/effect/registration.ts`, `packages/core/src/plugin/internal.ts`, `packages/core/src/plugin/host.ts`, `packages/core/src/plugin/supervisor.ts`, `packages/core/src/plugin/service.ts`
- Event Bus & SSE Feed: `packages/core/src/bus.ts`, `packages/server/src/event-feed.ts`, `packages/server/src/handlers/event.ts`, `packages/client/src/shared-events.ts`
- Config Layering & Permissions: `packages/core/src/config.ts`, `packages/schema/src/permission.ts`, `packages/core/src/permission.ts`
- Agent Surfaces (MCP, CLI, Code Mode): `packages/core/src/mcp/index.ts`, `packages/client/src/mcp.ts`, `packages/cli/src/commands/handlers/api.ts`, `packages/core/src/codemode/tool.ts`, `packages/core/src/codemode/catalog.ts`, `packages/codemode/src/openapi/index.ts`
- Client-Side Plugins (GUI & TUI): `packages/plugin/src/gui/plugin.ts`, `packages/plugin/src/gui/host.ts`, `packages/desktop/src/main/plugin/host.ts`, `packages/plugin/src/tui/plugin.ts`, `packages/tui/src/component/panel-host.tsx`
