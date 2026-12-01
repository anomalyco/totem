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

