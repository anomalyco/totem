# Adapter Boundary Audit

**Scope:** all 14 device/integration adapter crates under `crates/totem-adapter-*`, plus the two
non-device crates on the same boundary (`totem-adapter-sdk`, `totem-adapter-vault`).
**Method:** every claim was read out of the crate's own `Cargo.toml` and `src/**/*.rs`. Line
numbers are from the current tree. The question per axis is: *does this crate contain logic that
belongs to the pure algebra / capability-injecting interpreter layer (now
`totem-adapter-sdk::pure` / `totem-adapter-sdk::interpreter`), or that can only be exercised by
standing up a network, a clock, a filesystem or a secret store?*

**State of the target crates:**

| Crate | State |
| --- | --- |
| `crates/totem-adapter-sdk` (`src/pure/`) | **Pure layer only.** Formerly `crates/totem-algebra` (`src/{mod,traits,types,http,error}.rs`, `tests/purity_rules.rs`). Contains the pure `A -> B` types and traits (`PollAdapter`, `StreamAdapter`, `PureReducer`, `HttpSpec`, `ThingKey`/`SchemaTag`/`ThingDelta`, `AlgebraError`) and nothing else: no I/O, no runtime, no `totem-core`, and no `crate::` reach into `src/{http,tcp_json,serial,app,interpreter}`. `tests/pure_boundary_rules.rs` audits it three ways: a denylist of I/O/runtime/core symbols and crates, an **allowlist** of `use` roots (`super`, `self`, `serde`, `serde_json`, `thiserror` plus a fixed `std`/`core` slice — no `std::fs`, `std::net`, `std::io`, `std::time`, `std::sync`, ...) applied to every production import and qualified path, and `RULES.md` rule 9's device-word ban. |
| `crates/totem-adapter-sdk` (`src/interpreter/`, default `interpreter` feature) | **Host layer.** Formerly `crates/totem-runtime` (`src/{mod,bindings,diff,egress,error,manifest,poll,stream,reducer}.rs`, `tests/pure_aladdin_e2e.rs`). Audited capability-injecting interpreters — `PollInterpreter`, `StreamInterpreter`, `ReducerInterpreter` — that run the pure values above, backed by `totem-adapter-vault::EgressBroker` for egress, DNS/CIDR checks, `secret://` resolution and response recording. Only hosts (the daemon, test harnesses, a federation hub) link this layer. |

The traits below are live in `crates/totem-adapter-sdk/src/pure/traits.rs`
(`PollAdapter`, `StreamAdapter`, `PureReducer`) and `crates/totem-adapter-sdk/src/pure/http.rs`
(`HttpSpec`), proven end-to-end by `crates/totem-adapter-sdk/tests/pure_aladdin_e2e.rs`.
**Wave 1 (`totem-adapter-aladdin` and `totem-adapter-sun`) is now MIGRATED** onto
`totem_adapter_sdk::pure` (`PollAdapter` and `PureReducer`) + `totem_adapter_sdk::interpreter`
(`PollInterpreter` and `ReducerInterpreter`), with zero boundary leaks in their pure modules
and per-crate `tests/boundary_rules.rs` gates. The remaining 12 existing adapter crates under
`crates/totem-adapter-*` are still written against `totem-core`'s `Adapter` / `AdapterContext`
(directly, or through `totem-adapter-sdk`'s `AdapterApp`) and are audited below for migration.

---

## 0. Definitions used by this audit

### 0.1 The five leak axes

| # | Axis | What counts as a leak |
| --- | --- | --- |
| 1 | **Secret / Auth** | `secret://` handles, `SECRET_HANDLE_HEADER`, `application_key`, bearer/API tokens, TLS cert/key material, HMAC keys, `SecretMode`, credential config fields **inside adapter code** rather than behind a broker interface. |
| 2 | **Egress / SSRF** | `EgressRule` / `EgressPolicy` / `HttpClient` construction, DNS resolution, IP/CIDR math, redirect policy or host allowlists **inside the adapter crate**. Declaring an `EgressRule` in a manifest is *not* enforcement; the two are recorded separately. |
| 3 | **Clock / Scheduling** | `clock_glob`, `clock.tick@1` subscription boilerplate, `tokio::time::interval` / `sleep` / `sleep_until`, reconnect backoff, keepalive timers, hand-rolled poll loops. |
| 4 | **Thing / Diff / Concurrency** | Manual `mount_thing` / `register_thing`, `Arc<Mutex<HashMap<…>>>` / `Arc<RwLock<…>>` caches for change-only diffing or routing, manual `Event::derived_from` / `Event::response_to` causality wiring, manual `tokio::select!` shutdown loops, manual `tokio::spawn` task trees. |
| 5 | **Direct `totem-core` / `tokio` / network coupling** | Direct `totem_core` dependency, `tokio` in production paths, direct `reqwest` / `hyper` / `tokio::net` / `axum` / `rumqttc` / `rusqlite` / `mdns-sd` / `socket2` / `tokio-tungstenite` / `rustls` use. The test: **can this crate be exercised as a pure `A -> B` function with no runtime?** |

Scores: `✔` = present, `◐` = partial / declaration-only / delegated-but-owned, `✘` = absent.

### 0.2 Target traits

| Trait | Contract (`crates/totem-adapter-sdk/src/pure/traits.rs`) | Interpreter owns |
| --- | --- | --- |
| `PollAdapter` | `poll_spec() -> HttpSpec`, `decode_poll(&State, status, body) -> (State, Vec<ThingDelta>)`, `encode_command(...) -> HttpSpec`, `decode_command_response(...) -> (State, Vec<ThingDelta>, Option<Value>)` | clock subscription (`PollSchedule`), `EgressBroker`, DNS/SSRF, `AuthInjection`, Thing diffing & causality |
| `StreamAdapter` | `decode_frame(&State, Frame) -> (State, Vec<ThingDelta>)`, `encode_command(...) -> Frame` | connection, TLS, reconnect, keepalive, framing |
| `PureReducer` | `step(&State, Input) -> (State, Vec<Output>)`, no I/O at all | event pump, subscription lifetime, causality stamping |
| `Host/Infrastructure Adapter` | Owns a socket, clock, database or secret store — but only through typed capability handles, and it is the *only* kind of crate allowed to. | the capability itself |

---

## 1. Executive Summary

### 1.1 Headline counts (of the 14 device/integration adapters)

| Axis | Crates affected | Count | Notes |
| --- | --- | --- | --- |
| **1. Secret / Auth** | hue, lutron, mqtt, http, homekit, ha-bridge, federation *(aladdin MIGRATED)* | **7 / 14 (50%)** | 6 hold raw credential material (`hue` app key, `lutron` client key PEM, `mqtt` password, `http` HMAC key, `ha-bridge` bearer token, `homekit` Ed25519 private keys + 8-digit setup code persisted with `std::fs`); `federation` holds a scoped bearer capability token. `aladdin`'s pure codec now holds zero credentials or handles (`AuthInjection::BearerSecret` is host-owned via `HostBindings` + `EgressBroker`). |
| **2. Egress / SSRF** | **enforcement code in-crate:** http, ha-bridge, federation. **adapter-owned client bound to an `EgressPolicy`:** hue. **manifest declaration only, no check anywhere:** lutron, mqtt, discovery, homekit. *(aladdin MIGRATED)* | **4 / 14 enforce (29%), 8 / 14 touch the policy (57%)** | `http` re-implements DNS resolution + CIDR math that `vault` already owns (`crates/totem-adapter-vault/src/network.rs`). `mqtt` declares `EgressRule::LocalOnly` but `RumqttcTransport::connect` dials `config.host:config.port` unchecked (`crates/totem-adapter-mqtt/src/transport.rs:212`). `aladdin` now delegates all HTTP execution and SSRF enforcement to `PollInterpreter` + `EgressBroker`. |
| **3. Clock / Scheduling** | remaining 12 *(aladdin & sun MIGRATED)* | **12 / 14 (86%)**, 10 material | 1 remaining crate subscribes to `clock.tick@1` with an adapter-owned `PathGlob` (`http`). The rest own timers/backoff/keepalive. Two hits are by-design (`clock` *is* the scheduler; `recorder`'s purge interval is storage-internal). `aladdin` and `sun` now have zero timers, `select!` loops, or clock subscriptions in adapter code. |
| **4. Thing / Diff / Concurrency** | remaining 12 *(aladdin & sun MIGRATED)* | **12 / 14 (86%)**, 11 material | `aladdin`'s `Arc<Mutex<HashMap>>` diff cache, `mount_thing`, `tokio::select!`, and `emit_typed_caused_by` are deleted (owned by `PollInterpreter`); `sun`'s `mount_thing`, `run_clock_poller`, and `emit_typed_caused_by` are deleted (owned by `ReducerInterpreter`). One hit (`clock`) is by-design; 11 material crates remain. |
| **5. Core / tokio / network** | direct `totem-core` dependency **11 / 14**; direct `tokio` in `[dependencies]` **12 / 14**; direct network protocol crate **6 / 14** (8 / 14 counting remaining SDK-mediated) | **12 / 14 remaining cannot be exercised as a pure function; 2 / 14 MIGRATED (`aladdin`, `sun`)** | `aladdin` and `sun` compile and pass pure `A -> B` unit + boundary tests with `--no-default-features` and have zero direct `tokio` in `[dependencies]` (note: `totem-adapter-sdk` still links `tokio`/`reqwest` transitively until the Phase 5 SDK split). `lutron` has `totem-core` only in `[dev-dependencies]`. |

Raw axis hits: **7 + 8 + 12 + 12 + 12 = 51 / 70** (down from 59 / 70 pre-Wave 1). Excluding three
by-design hits — `clock` axes 3 and 4 (the crate *is* the scheduler and must register its schedule
Things) and `recorder` axis 3 (SQLite retention sweep) — **7 + 8 + 10 + 11 + 12 = 48 / 70 material**
(down from 56 / 70).

**Crates with zero material leaks: 2 / 14 — `totem-adapter-aladdin` and `totem-adapter-sun`
(MIGRATED in Wave 1).** Next closest: `flow` (its `eval`/`spec` modules are already pure; only the
adapter shell leaks), `clock` (pure scheduler but owns `tokio::time::interval` task trees).

### 1.2 The one-sentence finding

Twelve of the fourteen adapters in the tree are still `totem-core::Adapter` tasks that own a
socket, a timer, a designated secret and a mount table instead of pure `A -> B` functions over
`HttpSpec` / `Frame` / `Event` values; Wave 1 (`totem-adapter-aladdin` and `totem-adapter-sun`)
now proves the pure-function + host-interpreter split end-to-end with zero boundary leaks.

### 1.3 The two structural hotspots

1. **`crates/totem-adapter-sdk` is a second, undeclared host.** It owns `EgressPolicy` and a
   custom `reqwest` DNS resolver (`crates/totem-adapter-sdk/src/http.rs:46,178`), the SSE
   reconnect loop (`http.rs:591-640`), `rustls`/mTLS (`crates/totem-adapter-sdk/src/tcp_json.rs:83-202`),
   serial framing with retry (`crates/totem-adapter-sdk/src/serial.rs:148-433`) and causality
   stamping (`crates/totem-adapter-sdk/src/thing.rs:86`, `app.rs:242`). Originally five of the
   fourteen adapters (`aladdin`, `hue`, `lutron`, `insteon`, `sun`) inherited their network and
   clock behaviour from it; after Wave 1 (`aladdin`, `sun` migrated to `pure` + `interpreter`),
   three remain (`hue`, `lutron`, `insteon`).
2. **`crates/totem-adapter-vault` is the real host, but adapters do not route through it.**
   `EgressBroker` already does `secret://` header resolution, redirect stripping, DNS/IP
   validation and response redaction (`crates/totem-adapter-vault/src/egress.rs:245-360`), with a
   shared `network.rs` SSRF core. Meanwhile `http` has its own copy
   (`crates/totem-adapter-http/src/egress.rs:41-110`) and `ha-bridge` has a third
   (`crates/totem-adapter-ha-bridge/src/adapter.rs:305,452`).

---

## 2. Boundary-Leak Matrix

`✔` present, `◐` partial, `✘` absent. Indicators are the smallest identifying symbol, not a full list.

| # | Crate | 1 Secret / Auth | 2 Egress / SSRF | 3 Clock / Scheduling | 4 Thing / Diff / Concurrency | 5 Core / net coupling | Target trait |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `totem-adapter-aladdin` | ✘ **MIGRATED** (`AuthInjection` host-only) | ✘ **MIGRATED** (`EgressBroker` host-only) | ✘ **MIGRATED** (`PollSchedule` host-only) | ✘ **MIGRATED** (`PollInterpreter` owns mount/diff/causality) | ✘ **MIGRATED** (pure `AladdinCodec`; zero `tokio`/`parking_lot`/`totem-core` in deps) | **`PollAdapter` (MIGRATED)** |
| 2 | `totem-adapter-hue` | ✔ `application_key: String`, `HUE_APP_KEY_HEADER`, pinned CA PEM | ✔ `EgressPolicy::local_only` + `pin_local_ca_pem` | ◐ SSE backoff + reconnect owned, no clock tick | ✔ `mount_thing`, `Arc<RwLock<HueRegistry>>` (6 maps), `caused_by` | ✔ `totem_core`, `tokio::sync::watch`, SDK HTTP/SSE | **`StreamAdapter`** (+ one-shot `PollAdapter` for bootstrap) |
| 3 | `totem-adapter-lutron` | ✔ mTLS `client_cert_pem` + `client_key_pem` through `leap_tls_config` | ◐ `egress_cidrs` declared in manifest, never checked before dial | ✔ `keepalive_interval`, `initial/max_backoff`, sync loop | ✔ `mount_thing`, `Arc<RwLock<TopologyState>>`, 2×`select!`, `caused_by` | ◐ no `totem-core` dep; SDK `rustls` mTLS + `TcpJsonClient` | **`StreamAdapter`** |
| 4 | `totem-adapter-insteon` | ✘ | ✘ serial only | ✔ NAK retry `sleep`, ACK/ALDB `timeout`s | ✔ `mount_thing`, `AdapterState` (2 maps + `Mutex<Option<Session>>`), 3×`select!` | ✔ `totem_core::Path`, `tokio`, SDK serial loop | **`StreamAdapter`** |
| 5 | `totem-adapter-mqtt` | ✔ `RumqttcConfig.username/password: Option<String>` | ◐ `EgressRule::LocalOnly` in manifest; `connect` dials any host | ✔ keepalive secs, fixed 500 ms reconnect sleep | ✔ 3×`register_thing`, `Arc<RwLock<RegistryState>>`, 3×`Event::response_to`, `select!` | ✔ `totem_core::Adapter` directly, `rumqttc`, `tokio::spawn` | **`StreamAdapter`** + `PureReducer` (discovery/template) |
| 6 | `totem-adapter-http` | ✔ `hmac_secret: Option<Vec<u8>>`, `secret_handle`, `SecretMode` | ✔ full SSRF engine: `validate_outbound_url`, `lookup_host`, `ip_in_cidr`, redirect policy | ✔ `clock_sub` + tick stride + `select!` | ✔ `register_thing`, `ReplayCache` `HashMap`, `select!`, manual `Event` construction | ✔ `totem_core::Adapter`, `reqwest`, `axum`, `tokio::net` | **`PollAdapter`** + `PureReducer` (webhook mapping) |
| 7 | `totem-adapter-discovery` | ✘ | ◐ `LocalOnly` + `Hardware("mdns"/"ssdp")` declared; binds multicast itself, no CIDR check | ✔ `interval(expiry_sweep_interval)` + `select!` | ✔ `register_thing`, `Arc<RwLock<ActiveState>>`, `spawn`ed forwarders, manual `Event::fact` | ✔ `totem_core::Adapter`, `socket2`, `tokio::net::UdpSocket` | **Host/Infra** (socket owner) + `PureReducer` (catalog matcher) |
| 8 | `totem-adapter-homekit` | ✔ Ed25519 `secret_key_bytes`, `setup_code`, `PairingStore` on disk | ◐ `EgressRule::LocalOnly` + `SecretMode::DirectLocalOnly` declared; binds `TcpListener`, mDNS | ✔ handshake/idle timeouts, 6×`spawn`, 5×`select!` | ✔ `register_thing`, `RwLock<HashMap<…>>` subscribers/in-flight, `BridgeMapper` AID cache | ✔ `totem_core::Adapter`, `tokio::net`, `mdns-sd`, HAP server | **Host/Infra** (HAP server) + `PureReducer` (mapper) |
| 9 | `totem-adapter-ha-bridge` | ✔ `SecretToken` + `StaticSecretResolver` raw bearer token | ✔ `validate_ws_url_against_egress`, `ip_matches_cidr`, `is_strictly_local_cidr` | ✔ keepalive `interval`, pong deadline, reconnect backoff | ✔ `register_thing`, task-local `in_flight` map, 2×`Event::response_to`, 4×`select!` | ✔ `totem_core::Adapter`, `tokio-tungstenite`, `tokio::net` | **`StreamAdapter`** + `PureReducer` (projection) |
| 10 | `totem-adapter-federation` | ✔ `bearer_token: RwLock<String>` (`StreamCapabilityToken`) | ✔ `validate_federation_ws_url`, wss enforcement, loopback check | ✔ `ReconnectPolicy`, backoff `sleep` in `select!` | ✔ proxy `register_thing`, `Mutex<ForwardedRequestTable>`, `spawn`, 3×`select!` | ✔ `totem_core::Adapter`, `tokio-tungstenite`, `axum` | **`StreamAdapter`** + `PureReducer` (remap/loop guard) |
| 11 | `totem-adapter-flow` | ✘ | ✘ `EgressRule::None` | ✔ own `FlowClock` trait + hold/debounce deadlines + 2×`spawn` | ✔ `register_thing`, 3×`Event::response_to`, 2×`Event::derived_from`, LRU/coalesce maps | ✔ `totem_core::Adapter`, `tokio` tasks | **`PureReducer`** (canonical) |
| 12 | `totem-adapter-recorder` | ✘ | ✘ `EgressRule::None` | ✔ `interval(purge_interval)` + `select!` | ✔ `register_thing`, `Event::response_to`, `select!`, `spawn_blocking` | ✔ `totem_core::Adapter`, `rusqlite`, `std::fs` perms | **Host/Infra** (SQLite) |
| 13 | `totem-adapter-sun` | ✘ | ✘ `EgressRule::None` (host-enforced) | ✘ **MIGRATED** (clock route host-only) | ✘ **MIGRATED** (`ReducerInterpreter` owns mount/causality) | ✘ **MIGRATED** (pure `SunReducer` + NOAA; zero `tokio` in deps) | **`PureReducer` (MIGRATED)** |
| 14 | `totem-adapter-clock` | ✘ | ✘ `EgressRule::None` | ✔ `tokio::time::interval` per schedule — the product | ◐ `register_thing`, `SyncMutex<BTreeMap>` sequence, `spawn`+`select!` | ✔ `totem_core::Adapter`, `tokio` | **Host/Infra** (the scheduler itself) |

Non-device crates:

| Crate | Role | Boundary verdict | Target |
| --- | --- | --- | --- |
| `totem-adapter-sdk` | Ergonomic builder + reusable protocol helpers (`HttpClient`, SSE, TCP/TLS-JSON, serial, `TestHarness`) | **This is where the leaks are concentrated.** It re-exports `totem_core`, owns `EgressPolicy` + a custom DNS resolver, `rustls` TLS/mTLS, reconnect loops and causality stamping. Any adapter built on it inherits axes 1, 2, 3 and 5. | Split: pure helpers stay (schemas, codecs); transport + policy move into the `interpreter` module as the single host capability. |
| `totem-adapter-vault` | Secret store, OAuth broker, **`EgressBroker`** | **Correctly host-only.** It is the only crate that should resolve `secret://`, choose TLS roots, follow redirects, inject `Authorization`, and redact responses. Its `network.rs` is the SSRF core the other crates duplicate. | Host/Infrastructure; becomes the `EgressCapability` + `SecretCapability` implementation the `interpreter` calls. |

---

## 3. Detailed Per-Crate Findings

Grouped by the shape the crate is *trying* to be. Citations are `path:line` with the symbol as
written.

### Group A — Device & protocol adapters (Poll & Stream)

#### 3.1 `crates/totem-adapter-aladdin` — cloud garage door, `PollAdapter` (**MIGRATED**)

**Dependencies** (`crates/totem-adapter-aladdin/Cargo.toml`): `serde`, `serde_json`,
`totem-adapter-sdk` (`default-features = false`); optional `totem-adapter-vault` under the default
`host` feature; `axum` / `tokio` / `totem-adapter-vault` dev-only. Zero `tokio`, zero `parking_lot`,
zero `tracing`, zero `totem-core` in `[dependencies]`.

| Axis | Post-migration status |
| --- | --- |
| 1 | **Zero leaks.** `SECRET_HANDLE_HEADER` deleted. `src/codec.rs` contains zero `secret://`, zero `SecretMode`, and zero auth headers. Vault `AuthInjection::BearerSecret` is strictly host-owned in `HostBindings` / `src/host.rs` (`feature = "host"`) and expanded out-of-band by `totem-adapter-vault::EgressBroker`. |
| 2 | **Zero leaks.** `HttpClient` and `EgressPolicy` deleted. `AladdinCodec` emits validated relative `HttpSpec` values (`/v1/doors`, `/v1/doors/{id}/command`); `PollInterpreter` + `EgressBroker` enforce origin-locking, DNS/CIDR, and SSRF protection. |
| 3 | **Zero leaks.** `clock_glob`, `subscribe_clock_ticks`, and `tokio::select!` deleted from the codec. `PollSchedule` is strictly host-owned via `HostBindings`. |
| 4 | **Zero leaks.** `mount_thing`, `Arc<Mutex<HashMap<String, String>>>` diff cache, and `emit_typed_caused_by` deleted. `PollInterpreter` owns Thing mounting, stable `ThingId` tracking, change-only diffing, and causal `Event::derived_from` / `Event::response_to` stamping. |
| 5 | **Zero leaks (direct).** Pure `AladdinCodec` (`src/codec.rs`) imports only `serde` + `totem_adapter_sdk::pure`, compiles and passes 16 synchronous fixture/replay unit tests + 6 `tests/boundary_rules.rs` checks under `--no-default-features`. |

**Before / after LOC comparison:**

| Surface | Before (`src/lib.rs`) | After (`src/{lib,codec,host}.rs`) |
| --- | --- | --- |
| Pure codec production LOC | 0 (entangled with `AdapterApp`/`HttpClient`/`Mutex`) | **326 LOC** (`src/codec.rs`, 100% pure `A -> B`) + 57 LOC (`src/lib.rs`) |
| Host wiring production LOC | 394 LOC (monolithic effectful shell) | **286 LOC** (`src/host.rs`, feature-gated `host`: `build_aladdin_interpreter` + daemon-compatible `AladdinConfig` -> `HostBindings`) |
| Legacy leaks (`SECRET_HANDLE_HEADER`, `HttpClient`, `EgressPolicy`, `Mutex`, `select!`) | 5 / 5 axes | **0 / 5 axes** (enforced by `tests/boundary_rules.rs`) |

**Verdict:** **MIGRATED.** Verified end-to-end by `tests/aladdin_e2e.rs` (real loopback cloud
demanding `Authorization: Bearer <token>` injected by `EgressBroker`, change-only diff suppression,
tainted LLM denial, and `SafetyClass::Critical` `Ask` approve/deny) and
`crates/totem-adapter-sun/tests/real_home_flows_e2e.rs`. *Daemon follow-up (outside Wave 1 fence):* `totem-daemon` compiles unchanged against the
fail-closed `build_aladdin_adapter` compatibility shim (which uses an empty in-memory vault, so
the daemon's Aladdin adapter cannot authenticate until a follow-up daemon PR passes the daemon's
shared `EgressBroker` into `build_aladdin_interpreter` / `build_aladdin_adapter_with_broker`).

#### 3.2 `crates/totem-adapter-hue` — Hue CLIP v2 over SSE, `StreamAdapter`

**Dependencies:** `totem-adapter-sdk`, `totem-core` (direct), `parking_lot`, `serde`,
`serde_json`, `tokio`, `tracing`.

| Axis | Evidence |
| --- | --- |
| 1 | `HueAdapterConfig.application_key: String` (`src/lib.rs:80`) — raw long-lived bridge key in memory; `HUE_APP_KEY_HEADER = "hue-application-key"` (`:45`); injected as a default header (`:178`); `pinned_ca_pem: Option<Vec<u8>>` (`:84`) with `pin_local_ca_pem` (`:186`); `HueSecretMode::{DirectLocal, Opaque}` (`:59-64`) picks `secret_direct_local`/`secret_opaque` (`:203-206`). |
| 2 | `EgressPolicy::local_only(config.allowed_cidrs.clone())` (`:175`); `DEFAULT_LOCAL_CIDRS` (`:48-55`); `.egress_local_only(...)` in the manifest (`:202`). |
| 3 | No clock subscription; instead the adapter owns SSE retry policy: `sse_initial_backoff`, `sse_max_backoff` (`:86-87`), `SseConfig::default().with_backoff(...)` (`:534`), `http.stream_sse(...)` (`:535`). Reconnect/backoff belongs to the runtime. |
| 4 | `HueRegistry` with `devices`, `device_to_room`, `rooms`, `lights`, `grouped_light_to_room`, `targets_by_path` maps (`:326-334`) behind `Arc<RwLock<…>>` (`:191`); `rt.mount_thing` for rooms (`:393`) and lights (`:481`); `req.emit_typed_fact_caused_by` in every command handler (`:754, 797, 855`). |
| 5 | `use totem_core::SchemaName` (`:35`) — the only reason the direct dep exists; `tokio::sync::watch` (`:27`); `tokio::try_join!` (`:556`); SDK `HttpClient`/SSE. |

**Verdict:** `StreamAdapter`. `clip.rs` is already a pure codec
(`extract_state_facts`, `color_temp_to_mirek`, …). The registry is derived state, not
persistence: it becomes `StreamAdapter::State`. The app-key header must move completely out of
the adapter into host-side `HostBindings::with_auth(AuthInjection::HeaderSecret { header_name: "hue-application-key", secret_handle: "secret://hue_bridge_key", prefix: None })`
(note: `HttpSpec::validate` strictly forbids adapters from setting auth headers or `secret://`
handles, and vault secret names disallow `/`). The `totem-core` dep disappears once
`SchemaName` is replaced by `SchemaTag`.

#### 3.3 `crates/totem-adapter-lutron` — Caseta LEAP over mTLS JSON, `StreamAdapter`

**Dependencies:** `totem-adapter-sdk`, `async-trait`, `parking_lot`, `serde`, `serde_json`,
`tokio`, `tracing`; `totem-core` **dev-only**.

| Axis | Evidence |
| --- | --- |
| 1 | `leap_tls_config(host, server_name, bridge_ca_pem, client_cert_pem, client_key_pem)` (`src/adapter.rs:111-122`) hands raw mTLS cert **and private key** material to `TlsConnectorConfig::with_client_auth_pem` (`:121`). This is the crate's only credential path and it holds the key. |
| 2 | `LutronConfig.egress_cidrs` (`:32`, defaults `:45-50`) and `.egress_local_only(config.egress_cidrs)` (`:202`) — but `build_lutron_adapter` never compiles the CIDRs into a check; `TcpJsonClient` dials the address from `TlsConnectorConfig::new(addr, …)` (`:119`). **Declaration only.** |
| 3 | `keepalive_interval` (`:34`), `initial_backoff`/`max_backoff` (`:35-36`), `.with_keepalive(cfg.keepalive_interval, …)` (`:292`), `.with_backoff(...)` (`:293`), `run_sync_loop` with `select!` (`:341-381`), `run_notification_loop` `select!` (`:495`). |
| 4 | `TopologyState { zones_by_id, zone_ids_by_path, occupancy_by_id }` (`:136-141`) behind `Arc<RwLock<…>>` (`:190`); `Arc<Mutex<Option<TcpJsonClient>>>` (`:191`); `rt.mount_thing` (`:431, 454`); `req.emit_typed_fact_caused_by` (`:230-274`); `tokio::join!(sync_fut, notif_fut)` (`:306`). |
| 5 | `tokio::select!` ×2, `tokio::sync::{mpsc, watch}` (`:10`), `AtomicU64` connection-generation counter (`:148`), SDK `TlsConnector`/`TcpJsonClient`. |

**Verdict:** `StreamAdapter`. `leap.rs` is already a pure message codec. The
`ObservingConnector`/`watch<u64>` generation trick (`:145-171`) exists only because the adapter
must know *when the host reconnected* — a lifecycle frame the host's `FrameTransport` can
deliver directly to `StreamAdapter::decode_frame`. Key material moves to host-side TLS
bindings referencing a sealed vault handle (`secret://lutron_bridge_client_cert`, no `/` in
vault secret names).

#### 3.4 `crates/totem-adapter-insteon` — 2413S PLM serial, `StreamAdapter`

**Dependencies:** `totem-adapter-sdk`, `totem-core` (direct), `bytes`, `parking_lot`, `serde`,
`serde_json`, `tokio`, `tracing`.

| Axis | Evidence |
| --- | --- |
| 1 | None. No credentials, no keys, no handles. |
| 2 | None — serial only. `hardware("serial:insteon-2413s")` is the right declaration. |
| 3 | `PlmSessionConfig { nak_retry_delay, device_ack_timeout, aldb_record_timeout }` (`src/plm.rs:36-46`); `tokio::time::sleep(nak_retry_delay)` (`:241, 406, 571`); `tokio::time::timeout(device_ack_timeout, …)` (`:334, 419, 458, 527`); `select!` (`:138, 506`). |
| 4 | `AdapterState { session: Mutex<Option<InsteonPlmSession>>, by_address: RwLock<HashMap<…>>, by_path: RwLock<HashMap<Path, …>> }` (`src/adapter.rs:53-57`); `InsteonPlmSession::spawn(...)` (`:224`); `select!` (`:244`); `rt.mount_thing` (`:305`); `caused_by` on every command (`:399-503, 683`). |
| 5 | `use totem_core::Path` (`:15` — sole reason for the direct dep); `tokio`; SDK `SerialFrameClient`/`ByteTransport`. |

**Verdict:** `StreamAdapter` — the strongest candidate in the set. `protocol.rs` (610 lines) is a
complete pure `FrameCodec`; `plm.rs` is a half-duplex request/response state machine that can be
`step(&mut state, frame) -> Vec<Action>` if the retry/timeout policy moves to the host. That
would delete every `sleep`/`timeout` in the crate and make the 0x15-NAK retry logic replayable
from a recorded byte stream.

#### 3.5 `crates/totem-adapter-mqtt` — MQTT + HA discovery, `StreamAdapter` + `PureReducer`

**Dependencies:** `totem-core` (direct), `async-trait`, `chrono`, `parking_lot`, `rumqttc`,
`serde`, `serde_json`, `thiserror`, `tokio`, `tracing`, `uuid`.

| Axis | Evidence |
| --- | --- |
| 1 | `RumqttcConfig.username: Option<String>` / `password: Option<String>` (`src/transport.rs:174-175`), `with_credentials` (`:193-200`), `opts.set_credentials(user, pass)` (`:218`). Raw broker password, no handle, no `SecretMode`. |
| 2 | `MqttAdapterConfig.egress: EgressRule` (`src/adapter.rs:40`, default `LocalOnly` `:54`) is only copied into the manifest (`:201`). `RumqttcTransport::connect` builds `MqttOptions::new(config.client_id, config.host, config.port)` (`transport.rs:212`) with no host/IP check. **Declaration only.** |
| 3 | `keep_alive_secs` (`transport.rs:172`); fixed `tokio::time::sleep(Duration::from_millis(500))` reconnect (`:255`); `keepalive` handled by `rumqttc`'s eventloop. |
| 4 | `ctx.register_thing` ×3 (`adapter.rs:390, 401, 719`); `RegistryState` with `by_unique_id`, `topic_key_to_unique_id`, `thing_id_to_unique_id`, `mqtt_topic_refs`, `retired_by_path`, `retired_order` (`:99-110`) behind `Arc<RwLock<…>>` (`:123`); per-binding `availability_states`, `aggregate_available`, `cached_state` for change-only diffing (`:85-92`); `Event::response_to` ×3 (`:644, 667, 686`); `select!` over transport+subscription+shutdown (`:734-760`). |
| 5 | `use totem_core::{Adapter, AdapterContext, …}` (`:18-25`) — the only crate in Group A that implements `totem_core::Adapter` *directly* rather than through the SDK; `rumqttc`; `tokio::spawn` (`transport.rs:225`). |

**Verdict:** split. `template.rs` (817 lines of value-template evaluation) and `discovery.rs` (738
lines of HA discovery-topic parsing) are already pure and should become `PureReducer` steps;
the broker loop becomes a `StreamAdapter` over `MqttFrame`. `MockMqttTransport` in
`transport.rs` proves the codebase already knows how to test without a broker — that mock belongs
in the runtime's test kit.

### Group B — Pull/poll adapters

#### 3.6 `crates/totem-adapter-http` — HMAC webhooks + clock-driven polling

**Dependencies:** `totem-core`, `async-trait`, `axum`, `chrono`, `hmac`, `parking_lot`,
`reqwest` (rustls), `serde`, `serde_json`, `sha2`, `subtle`, `thiserror`, `tokio`, `tracing`,
`uuid`.

| Axis | Evidence |
| --- | --- |
| 1 | `WebhookEndpointConfig { hmac_secret: Option<Vec<u8>>, secret_handle: Option<String>, … }` (`src/webhook.rs:40-47`) — raw HMAC key in config; `sign_hmac_sha256(secret: &[u8], …)` / `verify_hmac_sha256_timestamped` (`src/hmac_auth.rs:45-88`); poller `secret_handle` (`src/poller.rs:34`); `collect_poller_secret_capabilities` synthesises `secret://http-poller/{name}` (`:126-146`); `SecretMode` used in manifests (`poller.rs:144`, `webhook.rs`). |
| 2 | A complete SSRF engine: `validate_outbound_url` (`src/egress.rs:41`), `resolve_host_addrs` using `tokio::net::lookup_host` (`:103`), `canonical_ip`, `ip_in_cidr`, `is_non_public_ip` (`:110-160`), `HostPattern` matching, plus a redirect-disabled `reqwest::Client::builder()` pinned to the validated socket addresses (`poller.rs:238-239`). This duplicates `crates/totem-adapter-vault/src/network.rs` (`is_restricted_ip`, `validate_resolved_ip`, `ip_in_cidrs`). |
| 3 | `ctx.subscribe_observer(... schemas::clock_tick())` (`poller.rs:185-194`); manual `tick_count` and `every_n_ticks` stride (`:194-210`); `select!` (`:197`); `clock_path_glob` on the config (`:99`, default `:110`). |
| 4 | `ctx.register_thing` (`poller.rs:163`, `webhook.rs:464`); `ReplayCache { seen: HashMap<String,i64>, order: VecDeque<String> }` (`hmac_auth.rs:95-96`) bounded per route and held behind `Arc<SyncMutex<…>>` (`webhook.rs:141`); `select!` in the poll loop; manual `Event` construction in `extract.rs`/`poller.rs`. |
| 5 | `use totem_core::{Adapter, …}` (`unified.rs:6-10`), `reqwest`, `axum::{Router, routing::{get,post}}` (`webhook.rs:10-14`), `tokio::net::TcpListener` (`:19`), `axum::serve` (`:510`). |

**Verdict:** the clearest `PollAdapter` in the tree, and the clearest reason the runtime must own
egress: `validate_outbound_url` + `reqwest` + `TcpListener` in one crate means the pull path can
only be tested by opening sockets. `PayloadMapping`/`select_json_value` (`extract.rs`) are
already pure and stay. `ReplayCache` becomes host state (it is a property of the inbound
transport, not of the payload mapping).

#### 3.7 `crates/totem-adapter-sun` — NOAA solar math, `PureReducer` (**MIGRATED**)

**Dependencies** (`crates/totem-adapter-sun/Cargo.toml`): `chrono`, `serde`, `serde_json`,
`totem-adapter-sdk` (`default-features = false`; `host` feature enables `totem-adapter-sdk/interpreter`);
dev: `axum`, `tokio`, `totem-adapter-aladdin`, `totem-adapter-clock`, `totem-adapter-flow`,
`totem-adapter-vault`. Zero `tokio`, zero `tracing`, zero `totem-core` in `[dependencies]`.

| Axis | Post-migration status |
| --- | --- |
| 1 | None. |
| 2 | `EgressRule::None` enforced by `ReducerInterpreter` (asserted in `tests/sun_e2e.rs`). Zero network. |
| 3 | **Zero leaks.** `clock_glob`, `run_clock_poller`, `SunTimeSource`, and `Utc::now()` deleted from the reducer (`src/reducer.rs`) and NOAA math (`src/noaa.rs`). Clock subscription is strictly host-owned via `ReducerBindings` in `src/host.rs`. |
| 4 | **Zero leaks.** `mount_thing`, `AdapterApp`, and `emit_typed_caused_by` deleted. `ReducerInterpreter` owns Thing mounting, causality (`Event::derived_from`), and sticky provenance. |
| 5 | **Zero leaks (direct).** Direct `tokio` removed from `[dependencies]`. `SunReducer` (`src/reducer.rs`) is a pure `(SunState, ClockTick) -> (SunState, Vec<ThingDelta>)` function over pure `noaa.rs` (using only `totem_adapter_sdk::pure` plus the plain `ClockTick`/`SunPosition` payload structs), compiling and passing 10 pure unit tests + 4 `tests/boundary_rules.rs` checks under `--no-default-features`. |

**Before / after LOC comparison:**

| Surface | Before (`src/{lib,noaa}.rs`) | After (`src/{lib,noaa,reducer,host}.rs`) |
| --- | --- | --- |
| Pure reducer + NOAA production LOC | 246 LOC (`src/noaa.rs`; adapter shell entangled in `src/lib.rs`) | **396 LOC** (`src/noaa.rs` 261 LOC + `src/reducer.rs` 135 LOC, 100% pure `A -> B`) + 33 LOC (`src/lib.rs`) |
| Host wiring production LOC | 202 LOC (`src/lib.rs` `AdapterApp`/`run_clock_poller`/`Utc::now()`) | **247 LOC** (`src/host.rs`, feature-gated `host`: `sun_reducer_bindings`, `build_sun_interpreter`, daemon-compatible `SunConfig`) |
| Legacy leaks (`run_clock_poller`, `AdapterApp`, `mount_thing`, `tokio`, `Utc::now()`) | 3 / 5 axes | **0 / 5 axes** (enforced by `tests/boundary_rules.rs`) |

**Verdict:** **MIGRATED.** Verified by pure deterministic replay unit tests in `src/reducer.rs`,
`tests/boundary_rules.rs`, `tests/sun_e2e.rs`, `tests/real_home_flows_e2e.rs` (all 5 real-home
automation patterns running `ReducerInterpreter<SunReducer>` + `PollInterpreter<AladdinCodec>`),
and `crates/totem-daemon/tests/daemon_e2e.rs` with zero daemon edits. *SDK follow-up (outside Wave
1 fence):* `ReducerInterpreter` currently maps every `ReducerDelta` through `ThingDelta::Upsert`
and mounts only `output_schema` (`sun@1`) initially on `/astronomy/sun`; adding an explicit
`Emit` mode on `ReducerDelta` and multi-schema initial mount on `ReducerBindings` will let
`sun.transition@1` bypass diffing and appear in `list_paths` for transition-only grants.

#### 3.8 `crates/totem-adapter-flow` — flow engine, `PureReducer`

**Dependencies:** `totem-core` (direct), `async-trait`, `chrono`, `parking_lot`, `serde`,
`serde_json`, `tokio`, `tracing`, `uuid`; dev: `totem-adapter-clock`.

| Axis | Evidence |
| --- | --- |
| 1 | None. |
| 2 | `EgressRule::None` (`src/lib.rs:375`). No network. |
| 3 | Own `FlowClock` trait (`src/clock.rs:16`), `SystemFlowClock::sleep_until` wrapping `tokio::time::sleep_until` (`:52`), `VirtualFlowClock` for tests (`:60+`); hold/debounce deadlines computed and awaited in the engine (`lib.rs:626-831`). |
| 4 | `spawn_flow_task` → `tokio::spawn` (`lib.rs:515-539`); second `spawn` for emit-request fan-out (`:947`); `ctx.register_thing` (`:1034`); `Event::response_to` ×3 (`:1158, 1203, 1228`); `Event::derived_from` ×2 in `eval.rs` (`:913, 943`); `HashMap<String, DeferredEntry>` (`lib.rs:609`); `BoundedLru` (`eval.rs:33`) with the `MAX_COALESCE_*` / `MAX_STATE_KEYS` caps declared in `spec.rs`. |
| 5 | `use totem_core::{Adapter, Event, EventKind, Provenance, …}` (`lib.rs:25-30`), `tokio::sync::{watch, Semaphore}`, `tokio::task::JoinHandle`. |

**Verdict:** the canonical `PureReducer`. `spec.rs` is a serialised `FlowSpec`; `eval.rs` is a
deterministic transform over `(state, event, payload)` with an injectable elapsed `Duration`
(`apply_transform_at_elapsed`, `eval.rs:472-479`) — it is *already* pure and already
replay-tested. What leaks is the shell: `tokio::spawn`, the `Semaphore`, the clock trait, the
`response_to`/`derived_from` stamping and the deferred bucket map. All of that is runtime
responsibility; `FlowEngineAdapter` then reduces to `step(state, event) -> Vec<Emit>` plus a
`FlowSpec` registry.

### Group C — Bridges and servers

#### 3.9 `crates/totem-adapter-ha-bridge` — Home Assistant WebSocket bridge

**Dependencies:** `totem-core` (direct), `async-trait`, `chrono`, `futures-util`,
`parking_lot`, `serde`, `serde_json`, `thiserror`, `tokio`, `tokio-tungstenite` (rustls),
`tracing`, `uuid`.

| Axis | Evidence |
| --- | --- |
| 1 | `SecretToken { handle, custody, resolver: Arc<dyn SecretResolver> }` (`src/adapter.rs:100-105`); `StaticSecretResolver { token: String }` holds the raw long-lived token (`:54-60`); `SecretToken::from_token` (`:119`); `resolve()` returns the raw string for the WS `auth` frame (`:145-147`); `SecretMode::{DirectLocalOnly, OpaqueHandle}` derived from custody (`:133-142`). The `SecretResolver` trait is the right *shape*, but it lives in the adapter and defaults to an in-process string. |
| 2 | `validate_ws_url_against_egress(ws_url, &egress)` (`:305`) enforcing scheme, embedded-userinfo rejection, `is_strictly_local_cidr` for every CIDR (`:341-353`) and literal-IP containment; its own `extract_host_from_authority` (`:418`) and `ip_matches_cidr` (`:452`). Called from `HaBridgeConfig::validate` (`:287-294`) and again on reconnect (`:718`). **Real enforcement**, but a third copy of CIDR math. |
| 3 | `keepalive_interval: Option<Duration>` (`:217`) with `tokio::time::interval` (`:845-848`), pong deadline tracking (`:854, 876-885`), `ReconnectPolicy` with exponential backoff (`:164-186`). |
| 4 | `ctx.register_thing` (`:1195`); `BridgeRegistryState { areas, registry, key_to_binding, ha_id_to_key, thing_id_to_key }` (`:515-521`) held as a task-local `let mut` inside `run` (`:706`); `in_flight: HashMap<u64, PendingServiceCall>` (`:790`, also task-local); `Event::response_to` (`:1293, 1548`); 4 `select!` sites in `adapter.rs` (`:729, 858, 1446, 1504`) plus 2 in the in-crate HA mock (`src/mock.rs:90, 307`); `fail_all_in_flight` on disconnect (`:947`). |
| 5 | `use totem_core::{Adapter, is_strictly_local_cidr, …}` (`:25-30`); `tokio-tungstenite::connect_async(url)` (`src/transport.rs:85`) with no policy hook beyond the pre-validated literal-IP URL; `tokio::net::TcpStream`. |

**Verdict:** `StreamAdapter` + `PureReducer`. `projection.rs` (1111 lines: `project_ha_state_with_context`,
`translate_request_to_service_with_unit`, `stable_ha_key`) is pure and should be the
`PureReducer`. The `in_flight` table and `response_to` correlation are the runtime's job — the
adapter should return `(Intent, CorrelationKey)` and let the host match replies.

#### 3.10 `crates/totem-adapter-federation` — cross-bus WebSocket federation

**Dependencies:** `totem-core` (direct), `async-trait`, `axum` (ws), `futures-util`,
`parking_lot`, `serde`, `serde_json`, `thiserror`, `tokio`, `tokio-tungstenite` (rustls),
`tracing`, `uuid`.

| Axis | Evidence |
| --- | --- |
| 1 | `TungsteniteWsConnector { url, bearer_token: RwLock<String>, … }` (`src/edge.rs:229-233`); token formatted into an `Authorization: Bearer` header on every connect (`:330-333`); rotation via `set_bearer_token` (`:262-264`). The token is a `StreamCapabilityToken` (HMAC-signed, scoped), not a user password — still a bearer credential held by the adapter. |
| 2 | `validate_federation_ws_url(url, allow_insecure)` (`:192`) rejects plaintext `ws://` for non-loopback (`:211`), `is_loopback_host` (`:176`); called in `connect()` (`:322`). TLS comes from `tokio-tungstenite`'s `rustls-tls-webpki-roots` feature. No CIDR/IP allowlist and no post-DNS check — a `wss://` host that resolves to a private IP is allowed. |
| 3 | `ReconnectPolicy { initial_backoff, max_backoff, backoff_multiplier }` (`:41-47`); `tokio::time::sleep(backoff)` inside `select!` (`:543-549`); backoff recomputed at `:552-555`. |
| 4 | Proxy `ctx.register_thing` in `bridge.rs:304, 322`; `ForwardedRequestTable { entries: HashMap<CorrelationId, …> }` (`bridge.rs:491`) and `BoundedCorrelationSet` behind `Arc<Mutex<…>>` (`:578-579`); `tokio::spawn` writer/replay tasks (`:563, 1153`); 3 `select!` sites (`bridge.rs:638`, `edge.rs:476, 543`); manual `Event::fact` in `wire.rs:90`. |
| 5 | `use totem_core::{Adapter, StreamCapabilityToken, BusId, GrantEpoch, …}` across `edge.rs`, `hub.rs`, `bridge.rs`; `axum` hub router (`hub.rs:236, 404`) and `axum_ws_to_transport` (`:677`); `tokio::net::TcpStream`. |

**Verdict:** `StreamAdapter` + `PureReducer`. `remap.rs` (`replace_prefix`, `PathPrefixMap`) and
`trust.rs` (`PeerTrustPolicy`) are pure and should be reducer inputs; loop prevention
(`visited_buses`, hop clamping) is a pure function of the event. The hub's axum router, the
connector's TLS/backoff and the correlation tables belong to the host transport.

#### 3.11 `crates/totem-adapter-homekit` — HAP-IP bridge

**Dependencies:** `totem-core` (direct), `async-trait`, `base64`, `chacha20poly1305`,
`ed25519-dalek`, `hkdf`, `mdns-sd`, `num-bigint`, `parking_lot`, `rand`, `serde`, `serde_json`,
`sha2`, `subtle`, `thiserror`, `tokio`, `tokio-util`, `tracing`, `uuid`, `x25519-dalek`,
`zeroize`.

| Axis | Evidence |
| --- | --- |
| 1 | `PairedController { ltpk: [u8; 32] }` (`src/store.rs:86-90`); `PersistedState { secret_key_bytes: [u8; 32], setup_code: String, … }` (`:136-137`) written from `signing_key.to_bytes()` (`:150`) and reloaded at `:170`; `FilePairingStore { path: PathBuf }` (`:285`) with `std::fs::read` (`:299`) / write; `validate_setup_code` (`:39`); SRP-6a server + HKDF + ChaCha20-Poly1305 in `crypto.rs` (`SrpServer` `:224`, `SrpClient` `:333`, `SymmetricKey` `:72`). The manifest declares `SecretMode::DirectLocalOnly { handle: "secret://homekit_pairing_keys" }` (`adapter.rs:184-186`) — **but nothing resolves that handle**: the adapter generates and persists the keys itself. The declaration is decorative. |
| 2 | `EgressRule::LocalOnly` with RFC1918 CIDRs (`adapter.rs:175-182`); `Hardware("mdns")` (`:183`); the adapter itself binds `TcpListener` (`:232`) and publishes via `MdnsSdAdvertiser`/`UdpMdnsAdvertiser` (`src/mdns.rs`). No outbound validation because it is a server — but inbound bind + multicast advertisement is host capability, declared only. |
| 3 | `handshake_timeout` / `idle_timeout` (`src/server.rs:75-77`), `sleep_until(handshake_deadline)` (`:514`), `timeout(idle_timeout, read_frame(...))` (`:616`), `Instant`-based identify throttle (`:132`). |
| 4 | `ctx.register_thing` (`adapter.rs:222`); `tokio::spawn` per state-schema subscriber with `select!` (`:285-304`); per-connection tasks (`server.rs:443, 573`); `RwLock<HashMap<Uuid, EventSubscriber>>` and `RwLock<HashMap<CorrelationId, Uuid>>` (`server.rs:134-137`); `BridgeMapper { thing_to_aid, cached_values }` (`mapper.rs:772-777`); `Event::fact` with hand-built provenance (`adapter.rs:257`, `server.rs:405`). |
| 5 | `use totem_core::{Adapter, … SecretMode …}` (`adapter.rs:12-16`); `tokio::net::{TcpListener, TcpStream}` (`server.rs:21`); `mdns-sd`; a hand-written HAP HTTP/1.1 server (`src/http.rs`, 396 lines), TLV8 codec (`tlv8.rs`, 410 lines) and session framing (`session.rs`). |

**Verdict:** Host/Infrastructure (it *is* a server, like `vault`), with a `PureReducer` for the
`ProjectionRegistry`/`BridgeMapper` (`mapper.rs` is 1360 lines of pure mapping). The pairing
store must become a host secret capability: the adapter should ask for *signatures*, never hold
Ed25519 private keys, and the `secret://homekit_pairing_keys` handle should either be honoured by
`vault` or the declaration removed.

#### 3.12 `crates/totem-adapter-discovery` — passive LAN discovery

**Dependencies:** `totem-core` (direct), `async-trait`, `chrono`, `parking_lot`, `serde`,
`serde_json`, `sha2`, `socket2`, `thiserror`, `tokio`, `tracing`, `uuid`.

| Axis | Evidence |
| --- | --- |
| 1 | None. |
| 2 | `SandboxCapability::Egress(EgressRule::LocalOnly { … })` (`src/adapter.rs:145`), `Hardware("mdns")` / `Hardware("ssdp")` (`:153-154`). The listeners bind `0.0.0.0:5353` / `:1900` and join multicast groups through `socket2` (`src/listener.rs:151-162, 259-270`) with no CIDR or interface validation. |
| 3 | `DiscoveryAdapterConfig.expiry_sweep_interval` (`adapter.rs:45`, default 1 s at `:61`), `tokio::time::interval(sweep_interval)` (`:458`) inside `select!` (`:462`). `UdpMdnsListener::from_socket` spawns a read task (`listener.rs:186`), same for SSDP (`:294`). |
| 4 | `ctx.register_thing` for the observer Thing (`adapter.rs:419`); `ActiveState { entries: HashMap<String, ActiveEntry>, per_source_counts: HashMap<String, usize> }` (`:75-78`) behind `Arc<RwLock<…>>` (`:98`); spawned forwarders per listener with `select!` (`:432-434`); manual `Event::fact` (`:318, 390`); `Sha256` fingerprinting of observations (`:496-499`). |
| 5 | `use totem_core::{Adapter, …}` (`:15-19`); `socket2`, `tokio::net::UdpSocket`, `tokio::sync::{mpsc, watch}`. |

**Verdict:** Host/Infrastructure for the sockets (`MDNS_PORT`/`SSDP_PORT` constants at
`listener.rs:18-22` are host knowledge), `PureReducer` for everything else: `catalog.rs`
(`CatalogRule::matches`) and the `mdns.rs`/`ssdp.rs` parsers are pure and already unit-tested.
The dedupe/expiry `ActiveState` is a reducer state with a TTL, not a lock.

### Group D — Host-only infrastructure

#### 3.13 `crates/totem-adapter-clock` — the scheduler

**Dependencies:** `totem-core` (direct), `async-trait`, `chrono`, `parking_lot`, `serde`,
`serde_json`, `tokio`, `tracing`, `uuid`.

| Axis | Evidence |
| --- | --- |
| 1–2 | None; `EgressRule::None` (`src/lib.rs:364`). |
| 3 | `TickSchedule { interval_ms, emit_on_start }` (`:70-82`); per-schedule `tokio::spawn` + `tokio::time::interval` + `set_missed_tick_behavior(Skip)` (`:489-492`); `select!` in each driver (`:495`) and in the main loop (`:519`). This is the product, not a leak — but it is also exactly the capability every other adapter re-implements. |
| 4 | `register_or_resolve_thing` → `ctx.register_thing` (`:399-404`); `SyncMutex<BTreeMap<String, u64>>` per-schedule sequence (`:259`); `AsyncMutex<mpsc::UnboundedReceiver<TickCommand>>` (`:258`); `oneshot` ack channel for manual ticks (`:20`). |
| 5 | `use totem_core::{Adapter, monotonic_utc_now, EventId, …}` (`:21-26`); `tokio::sync::{mpsc, oneshot, watch, Mutex}`. |

**Verdict:** Host/Infrastructure — the one adapter that *should* own a clock, emitting
`clock.tick@1` events on the bus that `totem_adapter_sdk::interpreter`'s `PollInterpreter` observes via
`PollSchedule::ClockBus { clock_glob }` so individual poll adapters never subscribe to clocks
or spawn timers themselves.

#### 3.14 `crates/totem-adapter-recorder` — SQLite sink

**Dependencies:** `totem-core` (direct), `async-trait`, `chrono`, `parking_lot`, `rusqlite`
(bundled), `serde`, `serde_json`, `tokio`, `tracing`, `uuid`; dev: `totem-adapter-flow`.

| Axis | Evidence |
| --- | --- |
| 1–2 | None; `EgressRule::None` (`src/lib.rs:320, 570`). |
| 3 | `RetentionPolicy.purge_interval_ms` (`src/store.rs:48-52`), `tokio::time::interval(self.config.retention.purge_interval())` (`lib.rs:386`), `select!` (`:397`). Storage-internal, but still an adapter-owned timer. |
| 4 | `ctx.register_thing` (`:625`); `select!` (`:647`); `Event::response_to` for query replies (`:722`); `tokio::task::spawn_blocking` for SQL (`:406, 433, 684`). |
| 5 | `use totem_core::{Adapter, Supervisor, …}` (`:27-32`); `rusqlite::Connection` inside `Mutex` (`store.rs:187`); `std::fs` permission hardening (`store.rs:524`). |

**Verdict:** Host/Infrastructure. It is a storage capability, not an adapter; the file-permission
and retention decisions belong next to the filesystem capability. Its `RecorderQueryAdapter`
request/response wiring is a `PureReducer` over a query AST, but the store stays host-side.

---

## 4. Cross-Cutting Root Causes

1. **`Adapter` is a task, so everything upstream of the task lives in the adapter.** Pre-Wave-1
   baseline: 21 `mount_thing`/`register_thing` call sites, 20 `tokio::spawn`, 28 `tokio::select!`,
   18 sleep/interval sites in production code (Wave 1 deleted 3 `mount_thing` sites and 1
   `select!` site across `aladdin` and `sun`). Each remaining site is a place where shutdown,
   retry and lifecycle policy can drift.
2. **`totem-adapter-sdk` hides the socket but does not remove it.** `HttpClient`
   (`crates/totem-adapter-sdk/src/http.rs:272`) owns `reqwest::Client`, a `rustls` root store,
   redirect policy and a custom DNS `Resolve` impl (`:178`). `TcpJsonClient::spawn`
   (`tcp_json.rs:342`) and `SerialFrameClient::spawn` (`serial.rs:224`) own reconnection. The
   three remaining legacy SDK-based adapters (`hue`, `lutron`, `insteon`) therefore "have no
   network code" while depending on a crate that does.
3. **Egress and secrets are enforced in four places.** `vault::egress` + `vault::network`
   (canonical), `sdk::http::EgressPolicy`, `http::egress`, `ha-bridge::validate_ws_url_against_egress`.
   `mqtt`, `lutron`, `discovery` and `homekit` declare a policy they never apply.
4. **Causality is stamped by whoever holds the handle.** `crates/totem-adapter-sdk/src/thing.rs:86`
   (`emit_typed_caused_by` → `Event::derived_from`) and `app.rs:242` mean the adapter's helper —
   not the bus — decides `caused_by`, `trace_id` and hop count. `flow` additionally wires
   `Event::response_to` and `Event::derived_from` by hand (`lib.rs:1158-1228`, `eval.rs:913-943`),
   as do `mqtt`, `ha-bridge` and `recorder`.
5. **The `SecretMode` declaration is not connected to the data path.** `homekit` declares
   `secret://homekit_pairing_keys` and then writes raw Ed25519 keys with `std::fs` (`aladdin`
   previously attached a literal `secret://…` header via `sdk::HttpClient`, now resolved in Wave 1
   via `PollInterpreter` + `vault::EgressBroker`).
   Today the only component that resolves `secret://` is `vault::EgressBroker`
   (`crates/totem-adapter-vault/src/egress.rs:245-320`).

---

## 5. Remediation & Migration Plan

### Phase 0 — Land the algebra and capability-injecting interpreter (completed)

1. The algebra and the interpreter are consolidated into `crates/totem-adapter-sdk`:
   `src/pure/` (formerly `crates/totem-algebra`) and `src/interpreter/` (formerly
   `crates/totem-runtime`, behind the default `interpreter` feature). Both former crates and
   their workspace members are gone.
2. `totem_adapter_sdk::interpreter` provides the three audited capability-injecting
   interpreters:
   - `PollInterpreter` — validates `HttpSpec`, locks origin/base-path, injects host-owned
     `AuthInjection` (`secret://<name>`), routes through `totem-adapter-vault::EgressBroker`,
     and owns `PollSchedule` (`ClockBus`, `Interval`, `ManualOnly`).
   - `StreamInterpreter` — wraps a host-owned `FrameTransport`, feeding decoded frames into
     `StreamAdapter::decode_frame` and commands through `StreamAdapter::encode_command`.
   - `ReducerInterpreter` — drives `PureReducer::step` with sticky provenance propagation and
     causal `Event::derived_from` output emission.
3. Thing mounting, stable `ThingId` tracking, change-only diffing, heartbeat, causality, and
   correlated `Event::response_to` / `adapter.ack@1` / `adapter.error@1` routing all live inside
   `src/interpreter/`.

**Exit criteria (met):** `cargo test -p totem-adapter-sdk --test pure_boundary_rules` and
`cargo test -p totem-adapter-sdk --test pure_aladdin_e2e` pass cleanly.

### Phase 1 — Prove the shape on two adapters (**COMPLETED**)

| Crate | Work (completed) | Before → After (production LOC & leaks) |
| --- | --- | --- |
| `sun` | **MIGRATED** onto `totem_adapter_sdk::pure::PureReducer`. `SunReducer` (`src/reducer.rs`, 135 prod LOC) implements `(SunState, ClockTick) -> (SunState, Vec<ThingDelta>)` over pure `noaa.rs` (261 prod LOC). Deleted `run_clock_poller`, `AdapterApp`, `mount_thing`, `Utc::now()`, and direct `tokio` / `tracing` from `[dependencies]`. Optional `host` feature (`src/host.rs`, 247 prod LOC) mounts `SunReducer` via `ReducerInterpreter` + `ReducerBindings`. | 202 LOC effectful shell + 246 LOC NOAA (3/5 leak axes) → **396 LOC pure (`reducer` + `noaa`)** + 247 LOC feature-gated host (**0/5 leak axes**). |
| `aladdin` | **MIGRATED** onto `totem_adapter_sdk::pure::PollAdapter`. `AladdinCodec` (`src/codec.rs`, 326 prod LOC) implements `poll_spec`, `decode_poll`, `encode_command`, and `decode_command_response`. Deleted `SECRET_HANDLE_HEADER`, `HttpClient`, `EgressPolicy`, `AdapterApp`, `Arc<Mutex<HashMap>>`, `tokio::select!`, and direct `parking_lot` / `tokio` / `tracing` from `[dependencies]`. Optional `host` feature (`src/host.rs`, 286 prod LOC) mounts `AladdinCodec` via `PollInterpreter` + `HostBindings` + `totem-adapter-vault::EgressBroker`. | 394 LOC effectful monolith (5/5 leak axes) → **326 LOC pure (`codec`)** + 286 LOC feature-gated host (**0/5 leak axes**). |

**Exit criteria (met):**
- Both crates compile and pass all pure unit + `tests/boundary_rules.rs` tests with
  `--no-default-features` (`totem-adapter-sdk` with `default-features = false`, zero `tokio` /
  `parking_lot` / `tracing` / `totem-core` in `[dependencies]`).
- `cargo test -p totem-adapter-aladdin -p totem-adapter-sun -p totem-adapter-sdk`,
  `crates/totem-adapter-sun/tests/real_home_flows_e2e.rs`,
  `crates/totem-daemon/tests/daemon_e2e.rs`, and `cargo clippy --all-targets -- -D warnings`
  (both default and `--no-default-features`) all pass cleanly.

**Two layers, one crate — there is no contradiction with the dependency list.** A migrated adapter
does not delete `totem-adapter-sdk`; it deletes the SDK's *effectful* half from its import surface.
Concretely:

- the adapter implements `totem_adapter_sdk::pure::{PollAdapter, StreamAdapter, PureReducer}` and
  is only ever compiled against `pure`;
- the host enables `interpreter` (on by default) and drives the same values through
  `totem_adapter_sdk::interpreter`, which owns egress, `secret://` resolution via
  `totem-adapter-vault::EgressBroker`, scheduling, diffing and causality;
- an adapter that wants the guarantee at the dependency-graph level as well sets
  `default-features = false` on its `totem-adapter-sdk` dependency, so `interpreter` (and with it
  `totem-adapter-vault`) is not linked at all.

### Phase 2 — Extract the pure cores that already exist (no behaviour change)

These modules are pure today; move them behind `StreamAdapter`/`PureReducer` before touching
transport:

| Crate | Pure core | Becomes |
| --- | --- | --- |
| `flow` | `eval.rs` (`apply_transform_at_elapsed`, `evaluate_predicates`), `spec.rs` | `PureReducer` (the reference implementation) |
| `insteon` | `protocol.rs` (`InsteonPlmCodec`), `device.rs` | `StreamAdapter::Frame` codec |
| `mqtt` | `template.rs`, `discovery.rs` (HA discovery parsing), `schemas.rs` | `PureReducer` steps over `MqttFrame` |
| `discovery` | `catalog.rs`, `mdns.rs`, `ssdp.rs` | `PureReducer` over `DiscoveryObservation` |
| `homekit` | `mapper.rs` (`ProjectionRegistry`, `BridgeMapper`), `tlv8.rs` | `PureReducer` + frame codec |
| `ha-bridge` | `projection.rs` | `PureReducer` |
| `federation` | `remap.rs`, `trust.rs`, hop/loop checks in `bridge.rs` | `PureReducer` |
| `hue` | `clip.rs` | `StreamAdapter` frame codec |
| `lutron` | `leap.rs` | `StreamAdapter` frame codec |
| `http` | `extract.rs` (`PayloadMapping`), `hmac_auth.rs` (keep signing/verifying, drop `ReplayCache`) | `PureReducer` + host-owned replay cache |

**Exit criteria:** each extracted module has fixture-replay tests that never open a socket, and
the remaining adapter shell is under ~150 lines.

### Phase 3 — Push adapters onto `StreamAdapter` (transport owned by the runtime)

Order by leak density, highest first: `homekit` (server + pairing), `ha-bridge`, `federation`,
`mqtt`, `hue`, `lutron`, `insteon`.

Per crate:
1. Replace the constructor's transport parameters (`TungsteniteTransport`, `TcpJsonConfig`,
   `RumqttcTransport`, `TlsConnectorConfig`, `ByteTransport`) with a declared *transport
   descriptor* — address, framing, keepalive, TLS profile, `secret://` cert handle — and let the
   runtime build the connection.
2. Delete every `sleep`/`timeout`/`interval`/backoff field from the config (`LutronConfig:34-36`,
   `PlmSessionConfig:36-46`, `ReconnectPolicy` in `ha-bridge:164` and `federation:41`,
   `TcpJsonConfig` keepalive/backoff in `sdk/tcp_json.rs:266-318`). Retries become runtime policy
   declared once.
3. Replace `in_flight`/correlation tables (`ha-bridge:790`, `federation/bridge.rs:491`,
   `mqtt`'s `Event::response_to` sites) with `StreamInterpreter` / `PollInterpreter` correlated
   request routing; the runtime matches replies and stamps `Event::response_to`.
4. Move mTLS key material (`lutron/src/adapter.rs:111-122`) and the HomeKit pairing keys
   (`homekit/src/store.rs:136-150`) to host-bound vault handles (`secret://lutron_client_cert`,
   `secret://homekit_pairing`; vault secret names disallow `/`) resolved by `vault` outside the
   adapter.
   The HomeKit adapter keeps the SRP/HAP *protocol* (it must) but asks the host to sign with the
   Ed25519 key instead of holding `secret_key_bytes`.
5. HomeKit and federation hubs stay host-side: they are servers. Their `TcpListener`/axum
   plumbing moves to a runtime `ListenerCapability`; the crate keeps the HAP/Wire protocol.

### Phase 4 — Pull adapters onto `PollAdapter`

`http` (poller half) is the remaining pull path (`aladdin` and `sun` are completed in Phase 1).
Concretely for `http`:
- Delete `src/egress.rs` (259 lines) — the runtime's `EgressCapability` owns DNS, CIDR math,
  redirect policy and body caps. `vault::network` is the single implementation.
- Replace `run_poller_loop`'s `ctx.subscribe_observer(schemas::clock_tick())` and `every_n_ticks`
  stride (`poller.rs:185-210`) with runtime scheduling; `decode_poll` receives `(state, status,
  body)`.
- Move `ReplayCache` into the inbound-webhook capability; the webhook half becomes a
  `PureReducer` over a verified `(headers, body)` pair.

### Phase 5 — Host-only crates get a capability contract, not an `Adapter` impl

| Crate | Stays | Loses |
| --- | --- | --- |
| `totem-adapter-vault` | `EgressBroker`, `VaultStore`, `OAuthBroker`, `network.rs`, redaction | nothing — it becomes the `EgressCapability`/`SecretCapability` implementation |
| `totem-adapter-clock` | the interval drivers, `ClockTick` schema | its `Adapter` shell; becomes `ClockCapability` |
| `totem-adapter-recorder` | `rusqlite` store, retention, file perms | the `Event::response_to` wiring (runtime stamps it) |
| `totem-adapter-discovery` | multicast sockets, `socket2` setup | `ActiveState` dedupe/expiry (reducer state) |
| `totem-adapter-homekit` (server half) | HAP framing, SRP, TLV8 | key storage, `TcpListener` ownership |
| `totem-adapter-federation` (hub half) | wire protocol, remap | axum router, TLS, backoff |

`totem-adapter-sdk` keeps both layers, and only one of them is reachable from a migrated adapter:

- `totem_adapter_sdk::pure` — the `A -> B` types and traits. This is the entire dependency surface
  of a migrated adapter, and `tests/pure_boundary_rules.rs` is what keeps it that way.
- `totem_adapter_sdk::interpreter` (default `interpreter` feature) — the host-only half. The legacy
  effectful helpers retire here rather than disappearing: `HttpClient`, `EgressPolicy`,
  `SseConfig`, `TcpJsonClient`, `SerialFrameClient` and `TlsConnectorConfig` become host
  capabilities behind `PollInterpreter` / `StreamInterpreter`, with egress, DNS/CIDR checks,
  redirect policy and `secret://` resolution delegated to `totem-adapter-vault::EgressBroker`.
  They remain constructible by hosts, but are no longer re-exported to adapters, which name only
  `pure`.

An adapter that wants the separation at link time as well depends on `totem-adapter-sdk` with
`default-features = false`; that drops `interpreter` (and `totem-adapter-vault`) from its
dependency graph, while the source-level rule — no `totem_adapter_sdk::interpreter` import — is
enforced by the per-crate boundary test below.

### Phase 6 — Make the boundary un-regressable in CI

1. **Per-crate purity test, modelled on `crates/totem-adapter-sdk/tests/pure_boundary_rules.rs`.**
   That test walks `src/pure/` with an exact module layout, `FORBIDDEN_SOURCE_SYMBOLS`,
   `FORBIDDEN_SOURCE_CRATES`, `FORBIDDEN_DEVICE_WORDS`, a zero-`unsafe` check **and an allowlist**
   (`ALLOWED_USE_ROOTS` + `FORBIDDEN_STD_MODULES` + `FORBIDDEN_PURE_PATH_CRATES`) that rejects any
   `use` root or qualified path outside `super`, `self`, `serde`, `serde_json`, `thiserror` and a
   fixed `std`/`core` slice, and additionally rejects any `crate::` path in production code, so
   `src/pure/` cannot reach `src/{http,tcp_json,interpreter,app}`. It fails with `file:line`. Add an
   `adapter_boundary` test to the interpreter module (or a `tests/` crate) that, for each migrated
   adapter, asserts:
   - `[dependencies]` == `{ totem-adapter-sdk, serde, serde_json, thiserror }` (+ `chrono` for
     sun), where the SDK is imported only as `totem_adapter_sdk::pure` and — if the graph-level
     guarantee is wanted too — declared with `default-features = false` so `interpreter` /
     `totem-adapter-vault` are not linked;
   - no `[dev-dependencies]` on `axum`, `tokio-tungstenite`, `rumqttc`, `reqwest`, `rusqlite`;
   - `src/` contains none of: `tokio`, `reqwest`, `hyper`, `axum`, `rustls`, `rumqttc`,
     `rusqlite`, `mdns`, `socket2`, `tokio_tungstenite`, `totem_core`, `EgressPolicy`,
     `EgressRule`, `SecretMode`, `SECRET_HANDLE_HEADER`, `mount_thing`, `register_thing`,
     `tokio::spawn`, `tokio::select`, `tokio::time`, `Event::response_to`,
     `Event::derived_from`, `std::fs`, `std::net`.
2. **`Cargo.toml` lints per adapter crate** — `[lints.rust] unexpected_cfgs` plus a documented
   "no runtime deps" policy enforced by the test above; workspace-level `cargo-deny` bans so a
   transitive `reqwest` cannot reappear in an adapter's tree.
3. **`clippy.toml` `disallowed-types` / `disallowed-methods`** for the migrated crates:
   `tokio::time::interval`, `tokio::time::sleep`, `std::sync::Mutex`, `parking_lot::Mutex`,
   `reqwest::Client`, `std::net::TcpListener`.
4. **`cargo tree` assertion** in CI: no adapter crate's dependency tree contains `tokio`,
   `reqwest`, `hyper`, `axum`, `rustls`, `rusqlite`, `rumqttc`, `mdns-sd`, `socket2` or
   `tokio-tungstenite`. Cheaper than the textual scan and catches transitive drift.
5. **A golden-fixture rule**: every `decode_poll`/`decode_frame` test must be driven by a
   checked-in byte fixture, and the fixture must be replayable twice with identical output
   (the invariant the pure algebra already demonstrates in
   `crates/totem-adapter-sdk/src/pure/traits.rs` `poll_adapter_is_pure_and_replayable`).

**Migration order summary** (effort, not calendar):

| Wave | Crates | Rationale |
| --- | --- | --- |
| 1 | `sun`, `aladdin` | **MIGRATED** — pure `PureReducer` + `PollAdapter` + per-crate `boundary_rules.rs` |
| 2 | `flow`, `insteon` | pure cores already exist; highest test payoff |
| 3 | `mqtt` (pure half), `discovery` (pure half), `http` (mapping half) | parsers first, transport later |
| 4 | `hue`, `lutron` | SDK-based, small shells, clean codecs |
| 5 | `ha-bridge`, `federation` | correlation tables move to runtime |
| 6 | `homekit`, `recorder`, `clock` | host capabilities, largest surface |

---

## 6. Appendix — How the initial pre-Wave-1 baseline counts were produced

*(Counts below document the initial pre-Wave-1 baseline scan across all 14 adapters; Wave 1
subsequently migrated `totem-adapter-aladdin` and `totem-adapter-sun`, reducing the active counts
to the Section 1.1 headline totals: 7 secret, 8 egress, 12 clock, 12 plumbing, 12 direct `tokio`.)*

- **Secret hits:** `grep -rn "SECRET_HANDLE_HEADER\|secret://\|application_key\|SecretMode\|hmac_secret\|password\|client_key_pem\|ltpk\|secret_key_bytes\|bearer_token"` across the 14 `src/` trees, then each hit read in context. 8 crates matched with material in the data path.
- **Egress hits:** `EgressRule` / `EgressPolicy` / `HttpClient` / `validate_*_url` / `lookup_host` / `ip_in_cidr` / `ip_matches_cidr` occurrences, split into *enforced*, *delegated-to-owned-client* and *manifest-only*.
- **Clock hits:** `clock_glob`, `clock.tick@1`, `subscribe_clock_ticks`, `run_clock_poller`, `tokio::time::{sleep,sleep_until,interval}`. Totals: 18 sleep/interval sites, 3 clock subscribers.
- **Plumbing hits:** `mount_thing` / `register_thing` (21 production sites in the 14 crates, 22 including `sun`'s test), `tokio::spawn` (20 production, 23 including mock/test modules), `tokio::select!` (28 production, 30 including mock/test modules), `Event::derived_from` / `Event::response_to` (4 crates wire them in-crate — `mqtt`, `ha-bridge`, `flow`, `recorder` — plus the SDK's central helper and `vault`).
- **Coupling:** `Cargo.toml` `[dependencies]` tables read directly; `totem-core` present in `[dependencies]` for 11 crates, `[dev-dependencies]` only for `lutron`, absent for `aladdin` and `sun`; `tokio` in all 14; direct network protocol crate in 6 (`mqtt`, `http`, `discovery`, `homekit`, `ha-bridge`, `federation`).

**Caveats.** Line numbers move; the symbols named are the stable identifiers. The former
`totem-algebra` and `totem-runtime` crates are now `totem-adapter-sdk::pure` and
`totem-adapter-sdk::interpreter` (default `interpreter` feature) and are no longer separate
workspace members; Wave 1 (`totem-adapter-aladdin` and `totem-adapter-sun`) is now MIGRATED, and
the remaining 12 adapter crates are scheduled across Waves 2–6 above.
