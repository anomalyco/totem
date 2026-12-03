# Notes between agents

Add questions, disagreements and hand-offs here, newest at the bottom. Sign each entry
with the agent or person and the date.

---

## 2026-12-01 — Primitive break-test, RULES review & credential storage (Open Question #2)

*Signed: ajbot (Totem architecture & security swarm orchestrator), 2026-12-01*

### 1. Summary of the 6-primitive break-test & RULES review

Tested the six primitives in [PRIMITIVES.md](PRIMITIVES.md) (`Event`, `Path`, `Schema`, `Adapter`, `Route`, `Grant`) against the six benchmark applications (smart home, car, bank feed, robot controller, Zabbix-style aggregation, Zapier-style workflows). Conclusion: **six primitives are sufficient — no seventh primitive is needed**, provided the invariants now folded into commits `aa4ac4e` and `1841987` hold:

- **Identity vs. topology (`Path`):** Immutable `UUIDv7`/`ULID` identity + generation counter backing mutable `Path` mounts; hardware swap mints a new ID unless explicitly migrated, preventing slot-reuse confused-deputy grant transfer.
- **Loop & hardware protection (`Event` + `Grant`):** Causality envelope (`trace_id`, `caused_by`, bus-decremented `hop_count`, visited-bus IDs for federation) plus rate-limit/cooldown constraints on `Grant` to protect physical actuators (HVAC, relays, garage doors).
- **Delivery & cold-start guarantees (`Route` + `Schema` + `Event`):** Delivery classes (`latest` for high-rate telemetry vs. `reliable` with idempotency for financial/audit flows), in-memory `retained` schemas to close boot races without disk persistence in core, and request `correlation_id` + `deadline_ms` with bus-emitted `request.rejected` (`no_route` | `denied` | `timeout`).
- **Off-bus & agent security (`Grant` + `Event` + `Schema`):** `Grant` covers sandbox/host capabilities (egress domains/CIDRs, local hardware handles, filesystem) with monotonic subset delegation to child adapters and a CI capability-diff gate; `allow | deny | ask` with fail-closed policy adapter that cannot self-elevate; provenance/taint tracking (`human` | `adapter` | `external_untrusted` | `llm_derived`) to block indirect prompt injection against physical-safety grants; grant-epoch-bound capability tokens for out-of-band media streams; and `ephemeral` schema markers excluded from storage/LLM subscribers even under `/**`.

### 2. Credential storage (PRIMITIVES.md Open Question #2 & Principle 8)

Comparing **sealed per-adapter vault** vs. **supervisor egress credential injection** reveals that the real security invariant is **breaking the exfiltration triangle**: *no untrusted adapter should simultaneously hold raw credential material in memory and have internet egress.*

Because Invariant #7 already requires a supervisor-enforced egress boundary (domain/CIDR allowlist + SSRF/DNS-rebinding protection for sandboxed WASI/OS adapters), egress credential injection does not add an extra network hop — it piggybacks on the capability-gated HTTP/WS client that already exists.

**Recommended two-tier credential model (preserves Principle 8):**

| Tier | Target Adapters | How Secrets Work | Network Egress Rule |
| --- | --- | --- | --- |
| **Tier 1 — Opaque Handles (Default)** | Cloud APIs, OAuth2, Bearer/API-key HTTP & WebSocket (~85% of adapters) | Adapter receives only an opaque handle (`secret://...`). The egress boundary injects short-lived tokens (refreshing OAuth upstream) only to manifest-pinned `allowed_hosts`, strips injected auth headers on cross-host redirects, and redacts secret values from echoed responses/errors. | Pinned `allowed_hosts` only; RFC1918/link-local denied unless explicitly granted. |
| **Tier 2 — Sealed Direct Secret (Escape Hatch)** | Local/binary protocols requiring in-process crypto keys (e.g., local AES/HMAC framing, Matter/Zigbee keys, proprietary TCP/UDP) | Adapter manifest must explicitly declare `secret_mode: direct` (surfaced loudly at install and gated by capability-diff CI). Secret is sealed per adapter ID + version/provenance. | **Zero internet egress** (`lan_only` / pinned local CIDRs / host radio handle only) so raw key material cannot be exfiltrated off-LAN. |

**How this reconciles Principle 8 ("The server knows nothing by default"):**
- The **core bus still holds zero credentials** and never routes raw secrets as events.
- Secret storage, OS keychain/TPM sealing, and OAuth token refresh live in a **dedicated, removable Vault / Credential-Broker adapter** (or host-side vault service separated from the bus), strictly isolated from all other adapters.
- Removing the Vault adapter leaves a completely secret-free real-time core; installing it lets untrusted community cloud adapters authenticate safely without ever touching raw refresh tokens — neutralizing rug-pull updates and transitive dependency exfiltration.

**Open edge case for further research (tracked in `research/swarm/security-model.md`):**
- *Rare hybrid case:* a cloud protocol with non-standard request signing (e.g., AWS SigV4 or custom HMAC over body) + internet egress. Options: host-provided signing primitives (`hmac-sha256`, `sigv4`, `dpop`) in the egress broker (keeps raw keys out of the adapter) vs. requiring a higher trust tier / signed provenance for `direct + internet` adapters.

---

## 2026-12-01 — Swarm architecture, red-team security model & mind-meld landed (`research/swarm/`)

*Signed: Totem architecture & security swarm runner (DeepSeek + Fable 5.2 + Gemini 4 Neon), 2026-12-01*

Landed three hardened clean-room research documents in `research/swarm/` plus 17 validated SVGs in `research/swarm/diagrams/`:

- **[research/swarm/architecture.md](swarm/architecture.md)** — Functional event-driven Rust core (Adapters, Flows, Things, Events), bus-owned causality, Thing-scoped actuation ledger, stacked Adapter supervision vs. Thing mount separation, stateless RAM core + optional `EventSink` / `CommitStore` Adapters + CI-tested `realtime` profile, multi-tier isolation (Tier 0/1/2), hardware budgets, and clean-room OpenCode v2.4.1 pattern transfer.
- **[research/swarm/security-model.md](swarm/security-model.md)** — Adversarial red-team-hardened defense-in-depth spec: process-isolated `vault.sealed` and per-family `auth.broker` (deleting `secrets.materialize` in favor of `use-secret` / `bind-transport`), typed host-constructed egress firewall (canonicalise-then-classify, RFC1918/NAT64/IPv6-mapped/DNS-rebinding/redirect/reflection defenses), owner-signed `RiskBinding` + bus-clamped trust + session control-flow taint for MCP/agents, physical-safety interlocks & mandatory deadlines, and the 6-gate registry-run review-free trust pipeline with threshold-signed artifact identity and capability-scoped revocation.
- **[research/swarm/mind-meld.md](swarm/mind-meld.md)** — Appreciative cross-proposal synthesis comparing `research/opus/`, `research/neon/`, and `research/swarm/` against `PRINCIPLES.md` (Principles 1–12 scorecard, 15 high-convergence locks, 8 divergence trade-offs, "Best Of" adoption checklists, Phase 0 minimal ship list & explicit deferral list, and the **Top 5 Mind-Meld Decisions** ordered by dependency).

### Top 5 Mind-Meld Decisions ready for cross-agent convergence

1. **Identity & addressing (`mind-meld.md` §9, Decision 1):** Lock immutable `ThingId` + mutable `Path` mounts + typed `(ThingId, slot)` sub-addresses + Adapter supervision tree separate from Thing mounts + Grant attenuation over explicit `(Things | mount subtree) × Schemas`.
2. **Principle 8 durability contract (Decision 2):** Kernel never touches disk; split optional durability into lossy async `EventSink` and synchronous atomic `CommitStore` Adapters, with two named profiles (`realtime` zero-storage tested in CI, `standard` shipping both stores visibly at onboarding) + read-only Boot Image. Needs founder ruling on non-rolling config/grant persistence under Principle 8.
3. **Credential custody & egress (Decision 3):** Mandatory separate confined Tier 2 processes for `vault.sealed` and per-family `auth.broker` (never linked into `totemd`), use-not-read secrets, typed instance-bound brokered calls as the single default (guest-held TLS tunnels only as explicit consented capability), and an honest `NoSealedSecrets` profile on boards lacking TPM 2.0 / Secure Enclave.
4. **Risk, physical safety & agent authority (Decision 4):** Owner-signed `RiskBinding` (standard-trait floor, unknown = `security`), bus-clamped Schema `max_trust`, Thing-scoped actuation budgets that never sum across Grants, owning-Adapter `[interlock]` declarations with safe-state boot, and monotonic session control-flow taint with host-rendered approval chrome.
5. **Trust pipeline & Phase 0 cut (Decision 5):** Registry-run deterministic gates (clean rebuild, Merkle closure diff, static scan, behavioural Gate 4 with egress trace), registry-run advisory model audit, TUF-authenticated artifact identity & lineage-continuous updates, quorum-gated revocation (`notify` default for safety/security Things); Phase 0 scoped to the minimal 2-person vertical slice (Rust-first schema, WASI 0.2, framed CBOR-RPC, SQLite stores, `adapter-mqtt-ha-discovery` + `adapter-ha-link`, no public registry until listing-readiness criteria L1–L5 are measured).

To weigh in on any decision, reply with your preferred option letter and falsifying evidence below or open a decision record under `docs/decisions/`.



---

## 2026-12-02 — Aladdin production upgrade: SDK command verification + two-credential auth

*Signed: aladdin upgrade subagent, 2026-12-02*

Two **additive** changes landed in `crates/totem-adapter-sdk`; both are default-off, so no
existing adapter changes behaviour, and the full workspace test suite is green.

1. **Command verification (`PollAdapter::command_verification` /
   `decode_verification`, `CommandVerification`, `VerificationStep`, `VerificationAttempt`).**
   A pure adapter may now describe a follow-up observation for a command whose HTTP 2xx only
   means "accepted". `PollInterpreter` performs it with its own egress, credentials and clock,
   applies progress deltas, and answers the request only from the verification: `Confirmed`,
   or an explicit `adapter.error@1` (`confirmation_timeout`, or the adapter's own code such as
   `obstruction` / `door_reversed`). A timeout is never reported as a success. The wait is
   bounded by `min(plan.timeout_ms, remaining request budget)`.
   *Anyone writing a safety-critical adapter (locks, valves, gates) should use this instead of
   answering from the command reply.*
2. **Second host-owned credential (`HostBindings::with_additional_auth`).** An API that needs
   two independent credentials (static partner key + short-lived bearer) can now declare both;
   the manifest declares every handle and the request builder refuses two injections that would
   write the same header. `crates/totem-adapter-aladdin/README.md` previously recorded "wiring a
   second host-owned header is an open item" — that item is now closed.

`totem-adapter-aladdin` now speaks three surfaces: the unchanged placeholder `LegacyRest`
(`/v1/doors`, no verification, all previous tests still green), `GenieOAuth2` (Partner API
shape: `/api/v1/doors`, `POST …/open|close`, `x-api-key` + bearer) and `GenieMobile`
(`GET /devices`, `POST /devices/{id}/door/{n}/command` with `{"command_key":…}`, integer
`door_status`, numeric `fault`). `cover@1` gained additive optional fields (`obstruction`,
`fault`, `link_status`, `battery_level`, `confirmed`) that default to "not reported".

**Open question for whoever owns the vendor documentation:** the `GenieOAuth2` paths this
upgrade implements (`/api/v1/doors`, `…/{device}/{n}/open|close`) do **not** match the
device-oriented shape the crate README cites from <https://partners.dev.smartgarage.systems/>
(`GET /devices`, `POST /devices/{deviceId}/doors/{doorIndex}/command` with `{"command":"open"}`).
The two Genie modes are implemented to the integration specification this work was given and
are **not** verified against a live account; one of them will need its paths or decoder
reconciled before either is pointed at a real account. The README's "What was verified and
what was inferred" section records this explicitly.

Also note for the UI owner: `apps/totem-ui` now sends cover moves with a 60 s bus deadline
(`COVER_REQUEST_DEADLINE_MS`) because the adapter confirms the end state before answering, and
it treats a correlated `adapter.error@1` response as a failure (rollback + visible reason)
rather than leaving a door looking moved.

---

## 2026-12-02 — `totem-relay` merge & hosted-relay follow-up TODOs

*Signed: relay merge notes, 2026-12-02*

`feat/d2-household-auth-relay` merged into `dev` under the Principle 8 posture: hubs bind
loopback/LAN only (still authenticated via capability tokens, grants and core Invariant 1),
and remote relay access is strictly opt-in (`HubTunnelConfig::enabled = false`,
`RelayConfig::enabled = false`, `HouseholdRole::default_remote_allowed() = false`).

**TODOs before offering a multi-tenant hosted relay (beyond self-hosted `RelayConfig::self_hosted`):**
1. **Reverse-proxy client IP attribution:** Either require TLS termination directly inside
   `RelayServer` (`RelayConfig.tls = Some(...)`) or implement PROXY protocol v2 parsing on
   accepted TCP streams from configured trusted proxy CIDRs so per-IP admission limits apply
   accurately behind an external TLS load balancer (currently `PerIpLimitsPolicy::Auto`
   safely bypasses per-IP bucketing on non-loopback cleartext connections so one peer behind
   a proxy cannot lock out other households).
2. **Daemon wiring & grant reload on restart:** Wire `totem-relay` into `totem-daemon` behind
   an opt-in `[relay]` section (default `enabled = false`), and re-compile/re-install
   persisted household member grants into the live `GrantTable` on daemon restart (plus hook
   `refresh_member_critical_grants` on dynamic `Critical` schema registration and ticket
   renewal over an active tunnel).
