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


