# Ship-Readiness Audit Scorecard: `anomalyco/wrath`

- **Audit date:** 2026-12-16
- **Overall verdict:** **NO-GO (HOLD)**
- **Finding totals:** **0 P0**, **13 P1** (7 functional/safety/UX, 6 structural/CI-guard), **25 P2**
- **Basis:** Static code audit synthesized from four scout reports (JS integrations, CLI/MCP/HomeKit/Aladdin, UI/PWA, and code organization/packaging).

## Status Update (2026-12-17)

**Closed:** All seven behavioral, safety and UX findings (P1-01 through P1-07), the concrete JS, CLI/client, MCP, HomeKit, UI/PWA and Aladdin P2s, and the local size check (P1-13a). PRs #104 through #111 cover boot and scene reliability.

**Remaining:** Tier 2 file splits, the CI size gate (P1-13b), Debian 12 tarball glibc alignment (PR #30, awaiting a digest pin), and real-device smoke tests. The original audit follows.

---

Zero P0 defects were found, and packaging/release automation is clean. However, `anomalyco/wrath` is **not ship-ready** today: seven behavioral/UX P1s break Somfy TaHoma local TLS auth, silently leave Aladdin doors stale without `[clock]`, drop physical wall-switch safety overrides on every adapter except Insteon, advertise 13 deleted crates in discovery, and break phone usability on the Connect and Activity screens. Separately, six structural P1s reflect unchecked file bloat (up to 8,870 non-test lines; 30+ files over the 1,500-line cap) with no ratcheting CI guard.

---

## 1. Executive Scorecard

| Area | Verdict | P0 | P1 | P2 | Key Evidence |
| :--- | :--- | :---: | :---: | :---: | :--- |
| JS Integrations & Plugin Host | **NO-GO** | 0 | 1 | 5 | Somfy TaHoma cannot auth to local self-signed TLS on port 8443 while declaring a secret (`integrations/somfy-tahoma/index.js:14`, `crates/wrath-plugin-host/src/script_spec.rs:299`). Five P2s: media `cmd.dialect` undefined, Ecobee `NaN`/partial emits, EV fixed 1s retry, stale deleted cloud devices, Bambu display name overwritten with owner slug. |
| Core Safety & Aladdin | **NO-GO** | 0 | 2 | 2 | `[aladdin]` validates without an enabled matching `[clock]` schedule while `ClockSection.enabled` defaults to `false`, leaving doors stale after startup (`crates/wrath-daemon/src/config.rs:1461-1492`). `HumanOverrideLease` requires `Origin::PhysicalControl`, emitted only by Insteon (`crates/wrath-core/src/safety.rs:347-360`). Two Aladdin P2s (no `poll_interval_secs`/docs gap, `startup_grace_secs` vs `confirm_timeout_secs`). |
| UI & PWA | **NO-GO** | 0 | 3 | 9 | Activity inspector hardcodes 388 px width beside list and clips close at 360 px (`apps/wrath-ui/src/view/timeline.rs:837`); narrow touch targets sit at 24-36 px (`apps/wrath-ui/src/view/mod.rs:376`); Connect screen cannot scroll when the iPhone keyboard opens (`apps/wrath-ui/src/view/connect.rs:194-203`). Nine P2s cover theme sync, dark swatches, Celsius routines, camera/history/routine/integration error states, SW update stall, and disabled pinch zoom. |
| Discovery & Dead Code | **NO-GO** | 0 | 1 | 1 | `DiscoveryCatalog::default_builtin()` still ships 28 rules naming 13 deleted crates (`crates/wrath-adapter-discovery/src/catalog.rs:228`). One P2 stale comment in `apps/wrath-ui/web/check/fake-shelly.mjs:3`. Workspace manifests, Docker, scripts, daemon, and SDK are otherwise clean of all 23 deleted crates. |
| Code Org & Size Guard | **HOLD** | 0 | 6 | 3 | Five target files sit at 4,219-8,870 non-test lines (P1); three more sit at 3,044-3,960 (P2); 30+ total files exceed 1,500 lines. No `scripts/file-size.sh` or `.github/workflows/ci.yml` line-count gate exists. |
| CLI, Client & MCP | **CONDITIONAL** | 0 | 0 | 4 | No P1s. macOS `EPERM`/`EACCES` and trailing-dot `.local.` drop the Local Network hint; offline-started `wrath-mcp` does not reconnect until the next call; MCP resource reads drop `TransportCause`; CLI swallows transport errors at two sites (`setup/mod.rs`, `everyday.rs`). |
| HomeKit Bridge | **CONDITIONAL** | 0 | 0 | 1 | No P1s. `/adapters/homekit` respects active `HumanOverrideLease` and critical direct control defaults off. One P2: garage fast-ack returns `204` before checking `item.r` (`crates/wrath-adapter-homekit/src/server.rs:2829-2888`). |
| Packaging & Release | **PASS** | 0 | 0 | 0 | Clean across `Dockerfile`, `.dockerignore`, `scripts/package-release.sh`, `apps/wrath-ui/web/build.sh`, and `compose.yaml`. Rust version matches `rust-toolchain.toml` (`1.100.0`); web `path =` deps, tarball assets for `deploy/install.sh`, and runtime paths all match. |
| **Total** | **NO-GO** | **0** | **13** | **25** | **0 P0; 7 ship-blocking behavioral/UX P1s + 6 structural/guard P1s; 25 P2s.** |

*Notes on scoring:* Multi-domain scout reports are split by area so each verdict is precise. Each finding is counted exactly once (for example, `wrath-adapter-homekit` file-size P2s live under **Code Org & Size Guard**, not **HomeKit Bridge**). Startup routine gating (`hub_started` before catch-up tick) and `apps/wrath-ui` `AGENTS.md` hygiene checks also passed with no findings.

---

## 2. Prioritized P0 & P1 Fix List (Disjoint PR Batches)

- **P0 findings:** **None (0).**
- **Deduplication:** All **13 P1** findings are distinct (zero cross-report duplicates). Two files appear in two P1s each and are handled without merge conflicts: `apps/wrath-ui/src/view/timeline.rs` (P1-05, P1-06) is bundled into **Batch 5**, and `crates/wrath-daemon/src/config.rs` (P1-02, P1-08) is strictly sequenced (**Batch 6a** merges after **Batch 2**).

### Tier 1: Ship-Blocking Functional, Safety & UX P1s (Batches 1-5)

Batches 1 through 5 touch strictly disjoint files and can run in parallel.

#### Batch 1: Plugin Host & Somfy TaHoma TLS
- **P1-01** `integrations/somfy-tahoma/index.js:14` (and `crates/wrath-plugin-host/src/script_spec.rs:299`) - Allow a host-supplied pinned CA/SPKI for LAN scripts declaring a secret field (or route Somfy through a certificate-pinned local session) so port 8443 self-signed hubs authenticate.

#### Batch 2: Aladdin Clock Validation
- **P1-02** `crates/wrath-daemon/src/config.rs:1461-1492` (with default at `crates/wrath-daemon/src/config.rs:4513-4521`, `crates/wrath-adapter-aladdin/src/host.rs:625-627`, `crates/wrath-adapter-sdk/src/interpreter/poll.rs:261-289`) - Reject enabled `[aladdin]` configs unless an enabled `[clock]` schedule matches `aladdin.clock_glob`, or give Aladdin its own bounded interval schedule with retry backoff.

#### Batch 3: Physical-Control Override Contract
- **P1-03** `crates/wrath-core/src/safety.rs:347-360` (plus lines `60`, `504-508`; reference `crates/wrath-adapter-insteon/src/adapter.rs:114`) - Emit `Origin::PhysicalControl` wherever a wire protocol unambiguously reports a physical button/paddle actuation (for example Lutron keypad buttons, Zigbee/Matter/Z-Wave local switch reports), while avoiding fabricated physical-control attribution on protocols that cannot distinguish a wall switch from an external app; also document the contract for external-controller bridges like Apple Home.

#### Batch 4: Discovery Catalog Cleanup
- **P1-04** `crates/wrath-adapter-discovery/src/catalog.rs:228` (also lines `239`, `255`, `271`, `340-473`, `510-513`, `523-712`; tests `842+`) - Delete or repoint to bundled plugin IDs all 28 builtin rules referencing 13 deleted `wrath-adapter-*` crates, remove stale comments, and update catalog tests.

#### Batch 5: Mobile & Narrow-Viewport UI
- **P1-05** `apps/wrath-ui/src/view/timeline.rs:837` (split at `177-189`; min width `apps/wrath-ui/src/lib.rs:526`) - On `k.narrow`, render the selected-event inspector as a full-width replacement/drawer instead of a fixed 388 px side column.
- **P1-06** `apps/wrath-ui/src/view/mod.rs:376` (also `apps/wrath-ui/src/view/timeline.rs:61`, `apps/wrath-ui/src/view/system.rs:19`, `apps/wrath-ui/src/view/system.rs:126`, `apps/wrath-ui/src/view/integrations.rs:39`) - Raise narrow `target_size` and enforce a 44 px minimum hit height/padding across every interactive control on narrow layouts.
- **P1-07** `apps/wrath-ui/src/view/connect.rs:194-203` (with `apps/wrath-ui/web/index.html:53`) - Wrap the Connect onboarding card in a scroll container with keyboard-inset bottom padding so lower fields, Connect, and the demo link stay reachable on 390x844 with the keyboard open.

### Tier 2: Structural Pure-Move Splits & CI Size Guard (Batches 6-10)

All splits below are pure-move refactors (no behavior changes). Keep each original file as its module root (`config.rs`, `runtime.rs`, `kernel.rs`, `state.rs`, `projection.rs`) so parent `lib.rs` files stay untouched and every batch remains file-disjoint.

#### Batch 6a: Split `wrath-daemon` Config *(sequence after Batch 2)*
- **P1-08** `crates/wrath-daemon/src/config.rs:1` - Move section structs/defaults/debug (`4340-8201`) to `config/sections*.rs` and validators (`186-560`, `1887-4318`, `8202-8860`) to `config/validate*.rs`, leaving `DaemonConfig` and loading in `config.rs`.

#### Batch 6b: Split `wrath-daemon` Runtime *(parallel-safe)*
- **P1-09** `crates/wrath-daemon/src/runtime.rs:1` - Move startup/lock/context (`203-832`) to `runtime/startup.rs`, adapter builders (`2289-4635`) to `runtime/adapters/*.rs`, `DaemonHttpAdapter` (`4853-5235`) to `runtime/http_adapter.rs`, and state-file task helpers (`5253-5549`) to `runtime/state_tasks.rs`.

#### Batch 7: Split `wrath-core` Kernel *(parallel-safe)*
- **P1-10** `crates/wrath-core/src/kernel.rs:1` - Extract `kernel/paths.rs` (`206-727`), `schema.rs` (`728-867`), `grants.rs` (`869-2110`, splitting match vs eval), `causality.rs` (`2150-2483`), `retained.rs` (`2483-2647`), `delivery.rs` (`2647-3202`), and `requests.rs` (`3202-end`).

#### Batch 8: Split `wrath-ui` State *(parallel-safe)*
- **P1-11** `apps/wrath-ui/src/state.rs:1` - Extract model/enums/messages (`80-1304`) to `state/model.rs`, the 2,000-line `update_unordered` match (`1956-3957`) into `state/update/*.rs`, and menu/routine/scene helpers (`4622-6330`) into `state/routines.rs` and `state/scenes.rs`.

#### Batch 9: Split HomeKit Controller Projection *(parallel-safe)*
- **P1-12** `crates/wrath-adapter-homekit-controller/src/projection.rs:1` - Extract schema builders/HAP UUIDs (`84-820`) to `projection/schemas.rs`, encoders/write plans (`856-1408`) to `projection/write.rs`, the 1,143-line `plan_service` (`2479-3622`) to per-service modules, and labels (`3904-4219`) to `projection/labels.rs`.

#### Batch 10: File-Size Ratchet & CI Gate *(split for `.github/` isolation)*
- **P1-13a** `scripts/file-size.sh:1` *(new file; parallel-safe)* - Add a ratcheting non-test line-count checker (warn > 800, fail > 1,500) outside `.github/` so it can land immediately without touching protected workflows.
- **P1-13b** `.github/workflows/ci.yml` *(blocked on CODEOWNERS + PRs `#28`, `#30`)* - Wire `scripts/file-size.sh` into CI as a tiny standalone `.github/` PR after coordinating with `@thdxr` and open PRs `#28` and `#30`.

---

## 3. Code-Organization & Simplify Summary

### God Files (> 1,500 Non-Test Lines)

Over **30 files** currently breach the 1,500-line hard cap, with no automated line-count gate. The 12 explicitly audited/flagged files are listed below (all line counts are non-test lines):

| File | Lines | Severity | Pure-Move Split Target |
| :--- | :---: | :---: | :--- |
| `crates/wrath-daemon/src/config.rs:1` | 8,870 | P1 | `config/sections*.rs`, `config/validate*.rs` |
| `apps/wrath-ui/src/state.rs:1` | 6,908 | P1 | `state/model.rs`, `state/update/*.rs`, `state/routines.rs`, `state/scenes.rs` |
| `crates/wrath-core/src/kernel.rs:1` | 5,841 | P1 | `kernel/{paths,schema,grants,causality,retained,delivery,requests}.rs` |
| `crates/wrath-routines/src/reader.rs:1` | 5,597 | Noted* | Outside primary 8-file audit; schedule follow-up split |
| `crates/wrath-daemon/src/runtime.rs:1` | 5,549 | P1 | `runtime/{startup,http_adapter,state_tasks}.rs`, `runtime/adapters/*.rs` |
| `crates/wrath-adapter-flow/src/lib.rs:1` | 4,750 | Noted* | Outside primary 8-file audit; schedule follow-up split |
| `crates/wrath-adapter-homekit-controller/src/projection.rs:1` | 4,219 | P1 | `schemas.rs`, `write.rs`, per-service `plan_service` modules, `labels.rs` |
| `crates/wrath-adapter-setup/src/flows.rs:1` | 3,960 | P2 | `discovery.rs` (`270-705`), `descriptors.rs` (`705-1261`), `registry.rs` (`1622-3178`), `validation.rs` + `secrets.rs` (`3261-3960`) |
| `crates/wrath-adapter-homekit/src/mapper.rs:1` | 3,744 | P2 | `hap_uuid.rs` (`104-504`), `registry.rs` (`680-1528`), `metadata.rs` (`1555-1755`), `characteristics.rs` (`1773-2369`), `mapper/bridge.rs` (`2594-3744`) |
| `crates/wrath-relay/src/household.rs:1` | 3,318 | Noted* | Outside primary 8-file audit; schedule follow-up split |
| `crates/wrath-adapter-homekit/src/server.rs:1` | 3,044 | P2 | `config.rs` (`394-577`), `bridge.rs` (`580-1492`), `connection.rs` (`1492-2118`), `requests.rs` (`2118-2609`), `handlers.rs` (`2609-3044`) |
| `crates/wrath-plugin-host/src/engine.rs:1` | 2,920 | Noted* | Outside primary 8-file audit; schedule follow-up split |

*\*Flagged by the scout as additional > 1,500-line files outside the primary 8-file target list (only `reader.rs` exceeds 5,000 lines; the other three sit between 2,920 and 4,750). Not assigned a severity in the scorecard total.*

### Dead-Code & Deleted-Crate Leftovers (`#65`-`#70`)

- **P1** `crates/wrath-adapter-discovery/src/catalog.rs:228` (`:239`, `:255`, `:271`, `:340-473`, `:510-513`, `:523-712`): 28 builtin rules still reference 13 deleted crates (`wrath-adapter-sonos`, `-wled`, `-lifx`, `-tv`, `-unifi`, `-solar`, `-ev`, `-frigate`, `-ups`, `-vacuum`, `-sonoff`, `-bambu`, `-hvac`).
- **P2** `apps/wrath-ui/web/check/fake-shelly.mjs:3`: stale comment still points to deleted `crates/wrath-adapter-shelly/src/codec.rs` (repoint to `integrations/shelly/index.js` or delete the sentence).
- **Verified clean:** Zero references to any of the 23 deleted crates remain in `Cargo.toml`, `Cargo.lock`, `docs/`, `scripts/`, `Dockerfile`, `compose.yaml`, `crates/wrath-daemon/src/`, or `crates/wrath-adapter-sdk/`. (Existing `config.rs` sections for `sonos`, `unifi`, `calendar`, `frigate`, `ev`, and `bambu` are live and consumed by `plugins/local.rs` and `plugins/legacy.rs`.)

### Packaging, Release & Hygiene Health

- **Packaging/release (PASS):** No confirmed defects in `Dockerfile`, `.dockerignore`, `scripts/package-release.sh`, `apps/wrath-ui/web/build.sh`, or `compose.yaml`. Rust toolchain aligns with `rust-toolchain.toml` (`1.100.0`), the Docker web stage copies all workspace `path =` dependencies, release tarballs contain every asset referenced by `deploy/install.sh`, and runtime paths agree (`/etc/wrath/wrath.toml`, `/var/lib/wrath`, `/usr/share/wrath/ui`).
- **UI/repo hygiene (PASS):** Zero `Mutex`, `RwLock`, `RefCell`, `Cell`, or `thread_local` tokens, and zero literal or escaped em dashes (`U+2014`) or middle dots (`U+00B7`) in non-comment lines under `apps/wrath-ui/src/**` or text files under `apps/wrath-ui/web/**`.

---

## 4. Live Verification & Open `.github/` PRs (`#28`, `#30`)

### Live Verification Status

No live hardware, daemon, CLI, or real-device browser/PWA runs were executed for this audit; all findings derive from static inspection (plus cited existing tests such as `crates/wrath-mcp/tests/mcp_events_e2e.rs:309-345`). Before moving the verdict from **NO-GO** to **GO**, execute a targeted live pass after Tier 1 merges:

1. **Somfy TaHoma (Batch 1):** Authenticate against a real local hub's self-signed TLS certificate on port 8443 using a secret-backed token and confirm polling/commands succeed.
2. **Aladdin (Batch 2):** Verify startup rejection when `[aladdin]` is enabled without a matching `[clock]` (or verify the new interval schedule), plus manual open/close refresh latency and `startup_grace_secs` behavior.
3. **Safety overrides (Batch 3):** Flip physical wall switches on at least two non-Insteon adapters (for example Hue, Lutron, Z-Wave, Zigbee, or Matter) and verify `/adapters/homekit` and automated writes are blocked for the 5-minute `HumanOverrideLease`.
4. **Discovery (Batch 4):** Trigger mDNS/LAN discovery and confirm events emit valid bundled plugin IDs with zero references to deleted `wrath-adapter-*` crates.
5. **Mobile & PWA (Batch 5):** Test on an actual iPhone (360-390x844, installed PWA and Safari): open the Connect screen with the software keyboard raised, open/close the Activity inspector, and confirm >= 44 px tap targets on timeline filters, temperature radios, integration back links, and settings tabs.
6. **Optional P2 spot-checks:** macOS Local Network permission denial (`EPERM`/`EACCES`) and trailing-dot `.local.` hint text; `wrath-mcp` offline startup followed by hub recovery; HomeKit garage fast-ack with `"r": true`.

*Doc-commit check:* If this scorecard or a companion doc is committed under `docs/`, note that `crates/wrath-daemon/tests/repo_paths.rs:49-61` inspects tracked files via `git ls-files` and enforces that every `docs/...` mention and relative Markdown link (minus `#anchor`) resolves unless listed in `NOT_REPO_PATHS` (`22-33`). `crates/wrath-daemon/tests/copy_rules.rs` only scans `.rs` files under `crates/*/src` and `examples/*/src`, not `docs/` Markdown, so Markdown copy rules remain a manual check.

### Open `.github/` PRs (`#28`, `#30`)

- `.github/` is protected by CODEOWNERS (owner: `@thdxr`).
- Open PRs **`#28`** and **`#30`** already touch `.github/` (their exact diffs were not part of the static scout inputs).
- **Coordination rule:** Keep Batches 1-9 and **Batch 10a** (`scripts/file-size.sh`) strictly free of `.github/` changes so they cannot conflict with `#28` or `#30`. Coordinate with `@thdxr`, wait for `#28` and `#30` to land (or rebase directly on top of them), and then open **Batch 10b** as a minimal PR wiring `scripts/file-size.sh` into `.github/workflows/ci.yml`.

---

## Appendix: Deferred P2 Index (25 Findings)

Listed for traceability against Section 1 counts; target as fast-follow PRs after Tier 1 P1s land.

- **JS Integrations (5):** `integrations/media/index.js:150` (reads `cmd.dialect` instead of `cmd.data?.dialect` from `bus.rs:238`); `integrations/ecobee/index.js:101-110` (missing temp/humidity yields `NaN`/`undefined` after partial emit); `integrations/ev/index.js:197-201` (OCPP fixed `sleep(1000)` with no backoff); `crates/wrath-plugin-host/src/kit.js:233-243` (deleted cloud devices stay mounted forever, `options.authoritative` unset); `crates/wrath-daemon/src/plugins/local.rs:602` (overwrites Bambu printer display name with `bambu-<slug>`, effect at `integrations/bambu/index.js:78,82`).
- **Aladdin (2):** `crates/wrath-daemon/src/config.rs:4933-4980` (no `poll_interval_secs`; `docs/integrations.md:1029-1037` omits `clock_glob`, `confirm_poll_interval_ms`, `startup_grace_secs`, `friendly_paths`); `crates/wrath-daemon/src/config.rs:1470-1487` (`startup_grace_secs` not validated `< confirm_timeout_secs`).
- **CLI, Client & MCP (4):** `crates/wrath-client/src/error.rs:140-156` & `104-110` (`PermissionDenied` misses Local Network hint; `.local.` trailing dot not trimmed before check); `crates/wrath-mcp/src/server.rs:457-483` (offline startup does not start background reconnect pump); `crates/wrath-mcp/src/server/tools.rs:422-423,436-437,450-451` & `routines.rs:305` (resource reads discard `TransportCause` / silently fall back to empty inventory); `crates/wrath-cli/src/setup/mod.rs:753-757` & `crates/wrath-cli/src/everyday.rs:539-547,588` (two swallowed transport errors in `--remove` and approval watch).
- **HomeKit Bridge (1):** `crates/wrath-adapter-homekit/src/server.rs:2829-2888` (garage fast-ack returns `204` before checking `item.r` or device confirmation).
- **UI & PWA (9):** `apps/wrath-ui/src/state.rs:2051-2057` / `web/index.html:35-37` / `web/manifest.webmanifest:7-8` (runtime theme toggle leaves PWA chrome dark); `apps/wrath-ui/src/view/controls_devices.rs:1001` (bulb swatches hardcode `dark = false`); `apps/wrath-ui/src/state.rs:5452-5455` (non-editable routines ignore Celsius); `apps/wrath-ui/src/view/controls_devices.rs:737-752` (camera preview hides failures/staleness; demo camera disabled); `apps/wrath-ui/src/state.rs:1980-1986` (history failure discards chart and shows empty state); `apps/wrath-ui/src/view/routines.rs:267,305-313` (loading/offline shows contradictory "No routines yet"); `apps/wrath-ui/src/view/integrations_add.rs:749-750,1034` (integration details load failure has no retry); `apps/wrath-ui/web/sw.js:11-23` (service worker update waits until all clients close); `apps/wrath-ui/web/index.html:23` (viewport disables pinch zoom).
- **Dead Code (1):** `apps/wrath-ui/web/check/fake-shelly.mjs:3` (stale comment citing deleted `crates/wrath-adapter-shelly/src/codec.rs`).
- **Code Org (3):** `crates/wrath-adapter-setup/src/flows.rs:1` (3,960 lines); `crates/wrath-adapter-homekit/src/mapper.rs:1` (3,744 lines); `crates/wrath-adapter-homekit/src/server.rs:1` (3,044 lines).