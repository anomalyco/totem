# Security model: object capabilities, permissions and trust

## Summary

- Object-capability security fits "everything is an adapter": authority travels with an unforgeable reference, nothing holds ambient access, and a parent can hand a child only a subset of what it holds [1][2][3].
- Fuchsia and WASI show the working shapes: a component born into an empty namespace that reaches only what its manifest routes [3][4], and a runtime where a program can only do what it was linked with, through unforgeable handles [7][8].
- Deno supplies the permission vocabulary — deny by default, scope to a host, path or variable, revoke at runtime — and its limits: one thread shares one privilege level, and subprocess or FFI access escapes the sandbox [6].
- Home Assistant is the counter-example: every logged-in user is trusted [9], every custom integration runs in Core's process with Core's authority [10], and its advisories cluster at LAN endpoints, SSRF, stored XSS from device names and mobile-app tokens [9].
- Prompt injection has no reliable model-level fix [14]; the durable controls are structural — never combine private data, untrusted content and egress in one principal [15], scope tokens per task [16], require human approval for physical actions [14].

## How it works

### What object-capability security says

A capability pairs designation with authority: holding the reference *is* the permission, so there is no separate "who is calling" lookup [1]. Miller derives the model from three rules. Connectivity only begets connectivity — a reference can arrive only by introduction, by creating the object, by endowment at creation, or from the system's initial conditions [1]. Encapsulation is absolute: a reference does not reach an object's internals without its consent [1]. All authority is reached only through references, so anything globally accessible must be transitively immutable or it is an unconditional source of authority [1]. Rights amplification is the deliberate exception, where bringing two references together confers authority neither had alone, as with a sealer and its unsealer [1].

Fuchsia states the consequence: applications "have no ambient authority" and interact only with objects they were explicitly granted [2]. It also gives attenuation a concrete form — rights are attached to handles and can be reduced when a handle is duplicated or replaced, so a holder passes on less than it holds [5].

The model suits composition: the only thing one component can do to another is what it was handed [1]. An access-control list consults a table about the caller; a capability cannot be used unless held.

### Fuchsia: capability routing through a component tree

A newly created Fuchsia process "is empty": it cannot access kernel objects, allocate memory or execute code until given initial handles, so configuring a sandbox means configuring its namespace [4]. Components declare in their manifest what they provide, use, offer to children and expose to parents, and the framework grants a request only when a valid route exists from a provider [3]. Parents define the sandbox for their children, which makes hierarchical composition normal rather than special [3].

Routable types are protocol, service, directory, storage and dictionary, plus resolver and runner for environments [3]. The framework rejects routing cycles, with a "weak" dependency escape for a component that can tolerate a capability disappearing [3].

### Deno and WASI: permissions at the runtime edge

Deno is deny-by-default: with no flags a program has no filesystem, network, environment or subprocess access, and a refusal raises `NotCapable` [6]. Permissions are scoped to resources — a host for `--allow-net`, a directory for `--allow-read`, a variable for `--allow-env` — and `--deny-` flags override their `--allow-` counterparts, so a broad grant can be carved back [6]. A program can revoke its own permissions at runtime [6].

The limits matter as much. Deno places no limits on code at the same privilege level, and "all code executing on the same thread shares the same privilege level" [6]. `--allow-run` starts subprocesses with their own permissions, `--allow-ffi` loads native code that issues system calls directly, and the documentation says to treat both as `--allow-all` [6]. For untrusted code it recommends layers beyond permissions: a reduced worker, OS sandboxing, a VM [6].

WASI splits link-time capabilities (imported functions chosen at instantiation) from runtime capabilities (first-class, unforgeable handles that can be passed on without exposing other resources) [7]. Wasmtime's sandbox follows: no raw system calls, all interaction through imports and exports, and a capability-based filesystem API [8].

### Home Assistant: identity, tokens and a policy of trust

Home Assistant has users, groups and an owner; the groups are administrators, users and read-only users, and the owner always has every permission [12]. A logged-in app gets an access token valid for 30 minutes and a refresh token that expires after 90 days without use, revocable from the profile; refresh tokens come in normal, long-lived and system types [12].

Providers are `homeassistant`, `trusted_networks` and `command_line`; only built-ins are supported, and a custom integration cannot add one [12][13]. `trusted_networks` skips the login prompt for configured addresses, and the docs warn that without the password provider as a fallback, anyone on that network can log in by selecting a user, with no password [13].

The policy is the important part. Home Assistant treats privilege escalation between logged-in users as non-qualifying because it "assumes every user is trusted"; it also declines reports needing a malicious third-party integration or host access [9]. Its docs agree: "a custom integration is Python in the same process as Core, and can do everything Core can", and the file-path allowlist is "not a sandbox" [10]. Two 2023 audits found three critical credential-theft issues and no authentication bypass, plus six non-critical issues across Core and the mobile apps, with the Core fixes shipped in 2023.9 [11].

### The advisory record

A representative selection of Home Assistant's advisories, as listed on 2026-12-01 [9]:

| Date | Issue | Severity | Fixed in |
| --- | --- | --- | --- |
| 2026-10-29 | SSRF in the SSDP service (CVE-2026-91131) | Moderate 5.4 | Core 2026.8.0 |
| 2026-09-16 | Stored XSS in the statistics graph card (CVE-2026-91130) | High 8.8 | Core 2026.7.0 |
| 2026-07-31 | Android and iOS apps forward NFC/QR tag scans without confirmation (CVE-2026-66060, CVE-2026-66061) | High 7.1 | Android 2026.5.3, iOS 2026.5.0 |
| 2026-06-18 | Konnected alarm state and zone topology exposed to unauthenticated LAN actors (CVE-2026-54317) | High 7.6 | Core 2026.6.0 |
| 2026-03-27 | Unauthenticated add-on endpoints exposed on the LAN by host networking (CVE-2026-34205) | Critical 9.7 | Supervisor 2026.03.2 |
| 2026-03-27 | Stored XSS in the map and history cards (CVE-2026-33044, CVE-2026-33045) | Moderate | Core 2026.1.2 |
| 2025-02-18 | Incorrect SSL validation for outgoing requests in Core and libraries (CVE-2025-25305) | High 7.0 | Core 2024.1.6 |
| 2023-12-14 | User accounts disclosed to unauthenticated LAN actors (CVE-2023-50715) | Moderate 4.2 | Core 2023.12.3 |
| 2023-03-08 | Authentication bypass in the Supervisor API (CVE-2023-27482) | Critical 10.0 | Core 2023.3.2, Supervisor 2023.03.3 |

The 2023 audit batch adds three critical login and frontend issues, including a javascript URI in the `auth_callback` login that permitted full takeover, plus tunnel-reachable local webhooks and URL-loading issues in the mobile apps [9][11].

The record concentrates at four places. Endpoints reachable without a token: the Supervisor bypass (10.0), add-on endpoints exposed by host networking (9.7), account disclosure and the Konnected alarm leak [9]. Server-side fetches of attacker-influenced URLs: the Core, mDNS and SSDP SSRF reports and incorrect TLS validation in Core and its libraries [9]. Home Assistant's shared web session validates certificates and refuses redirects from the internet to the local machine, so an integration that builds its own HTTP client has to get both right itself [10]. Device data rendered as interface: four stored-XSS advisories in cards and tooltips, including a malicious device name and an entity name, which with owner-level rights reaches the whole installation [9]. Bearer tokens outside the browser: the iOS SSID report, the WebView bridge, invite-link phishing and tag scans [9].

### Four threat models for a home hub

| Threat | Entry point | What it reaches | Home Assistant evidence | What actually stops it |
| --- | --- | --- | --- | --- |
| LAN attacker | An unauthenticated endpoint, a discovery protocol, or a spoofed device | Whatever the endpoint exposes; with `trusted_networks`, a full session | Account and alarm-topology leaks on the LAN; SSRF through SSDP and mDNS [9] | No implicit trust by network location; pairing is an explicit grant; egress allowlists |
| Malicious or compromised integration | Install or update of third-party code | Everything the host process can do | Custom integrations run in-process with Core's authority [10]; policy declines these reports [9] | Sandbox plus manifest grants; signing and a capability-diff review |
| Cloud or account takeover | Phishing, token theft, a leaked app token, a hostile login callback | The account, then every device it can command | Critical `auth_callback` takeovers and deeplink phishing [9][11] | Device-bound short-lived tokens; no bearer in URLs or tags; re-auth for sensitive actions |
| Agent prompt injection | Text or images the agent reads | Any tool the agent holds, including actuators and egress | The tag-scan advisory is the non-LLM analogue: an untrusted string triggered automations without confirmation [9] | Taint tracking, scoped agent grants, human approval for physical actions |

### Prompt injection and agents

OWASP separates direct injection (the user's own prompt) from indirect injection, where instructions arrive inside external content, and notes that RAG and fine-tuning do not fully mitigate it: "it is unclear if there are fool-proof methods of prevention" [14]. Its mitigations are architectural — keep API tokens out of the model, restrict access to the minimum, require human approval for high-risk operations, segregate untrusted content [14].

Willison's formulation is the one to design against: an agent with private data, untrusted content and external communication can be talked into sending the first to the attacker [15]. Vendors usually fix these by removing the exfiltration path, because models do not reliably distinguish where an instruction came from [15].

MCP adds the protocol failures an agent platform inherits: confused deputy in proxy servers, token passthrough (forbidden, because it breaks rate limits, audit identity and audience checks), compromise of local servers, session hijacking, and progressive least-privilege scopes rather than one omnibus token [16].

The home version is sharper: a calendar entry that says "unlock the front door" is indirect injection with a physical effect, and Home Assistant's tag-scan advisory is the same shape without a model [9].

### Supply chain: Sigstore and TUF

Sigstore replaces long-lived keys with identity: an ephemeral key pair, an OIDC identity proved to Fulcio, a short-lived certificate binding the two, the key discarded after one signing, and the digest, signature and certificate recorded in Rekor, an append-only log [17]. Verification checks the signature, the identity, the chain to Sigstore's root of trust, and inclusion in the log [17]. The trust root is distributed using TUF principles and held by five keyholders [18]; Rekor's guarantees depend on the log being monitored, and timestamps are easier to forge in short windows than over the long term [18].

TUF addresses an attacker who controls the repository or the mirror. Four top-level roles — root, targets, snapshot and timestamp, plus an optional mirrors role — each with keys and a signature threshold [19]. Root delegates trust and keeps its keys offline; targets lists trusted files and can delegate partial trust; snapshot binds metadata versions against mix-and-match; timestamp proves freshness [19]. Compromising one key should not compromise clients, and rollback, freeze, mix-and-match and malicious-mirror attacks are detected [19][20].

They compose in practice. npm signs provenance attestations with Sigstore and logs them publicly, while saying provenance "does not guarantee the package has no malicious code": it links an artifact to source and build instructions that a consumer still judges [21]. For Rust dependencies, RustSec and `cargo-audit` cover known vulnerabilities in the lockfile, not authorship [22].

## What it means for Totem

**Adapters are the principals.** An adapter's manifest is its complete authority: bus patterns, host capabilities, secret mode, with no ambient authority to fall back on; a built-in has the same manifest shape as a third-party adapter [3][6]. That is stronger than Home Assistant, where every integration shares Core's process and privilege level [10].

**Adapters stacking is capability routing.** A Hue adapter that owns a bridge adapter that owns one adapter per light is Fuchsia's component tree: the parent offers a subset of what it holds, and a route that does not exist is a capability the child does not have [3][4]. Totem's rule that a child gets at most a subset of its parent's grants is the monotonic version of the same idea, and it should be enforced at spawn, not only at install ([RULES.md](../../RULES.md)).

**A grant is a hybrid, and that is fine if the check is total.** Authority is a path pattern checked by the bus, not an unforgeable reference — paths are names, and any adapter can name any path. The capability lesson survives in the policy (least authority, explicit delegation, attenuation), but enforcement is access-control-list-like, so the bus check is the entire boundary: no privileged path for built-ins, no endpoint that skips the check, no adapter that writes another's state directly.

**Routes are the natural capability handles.** The thing worth making unforgeable is not the path but the subscription: "this adapter may receive these schemas on this subtree, until epoch N". Revocation then becomes an epoch bump rather than a recall of references, and audit can name the exact handle a decision applied to. The primitives draft already proposes this for stream handles [PRIMITIVES.md](../PRIMITIVES.md).

**Flows must be principals, not unions.** If a flow runs with the combined grants of its endpoints, it is a confused deputy by construction: a flow that reads a bank feed and posts to chat can be induced to move the first to the second. A flow needs its own grant, derived from the person who installed it and bounded by what its transform needs.

**Events carry the taint.** Provenance and the causality envelope let the bus answer "did this originate in something an outsider wrote?" Model output is not special: it is `llm_derived` and inherits `external_untrusted` from its causes. That is the only reliable place to enforce the injection rule, because it does not depend on the model behaving [14][15].

**Things have no authority; their adapters do.** A thing is a set of schemas, and discovery is not authorisation. Finding a bulb on mDNS or a printer on the LAN says nothing about whether it may be commanded; pairing is a human act that creates a grant. Home Assistant's SSRF and LAN-disclosure advisories are what discovery code looks like when it is also trusted [9].

**Views are principals too.** The MCP adapter, the CLI and the HTTP API should each hold a grant like any other adapter. In Home Assistant the API *is* the system; an API adapter that can do everything would recreate that single trust level.

## Design implications

1. **Three capability blocks in every manifest.** Declare `bus` (path patterns × schemas × verbs), `host` (egress domains and CIDRs, radios, USB, filesystem) and `secrets` (`handle` or `direct`). A missing block means none, never "default". Compile all three into one grant set at install so the capability-diff gate compares versions as one object, as [RULES.md](../../RULES.md) requires.

2. **Deny by default, scope by resource.** Follow Deno's shape rather than a boolean: `net: ["api.example.com"]`, not `net: true`; a subtree, not the tree. Make the narrow form the easy one in the schema, because a wide flag gets copied from the first example that works [6].

3. **Put egress outside the adapter.** The supervisor's HTTP and WebSocket client should be the only way out: resolve once and pin, refuse link-local, loopback and cloud metadata addresses, strip injected credentials on cross-host redirects, and enforce TLS verification in one place. Home Assistant's SSRF and TLS advisories are both failures inside Core's own fetch code and libraries, while an integration that builds its own HTTP client gets neither the certificate check nor the redirect refusal [9][10].

4. **Secrets are handles by default.** An adapter sees `secret://name`; the broker injects a short-lived token only to pinned hosts and offers signing operations for HMAC, SigV4 and DPoP so the key never enters adapter memory. `direct` secrets require no internet egress, keeping the exfiltration triangle broken (decision 6 in [PRIMITIVES.md](../PRIMITIVES.md)).

5. **Attenuate on the adapter tree, never amplify.** Compute a child's effective grant as the intersection of what the parent holds and what the child asks for, at spawn; refuse a child that asks for more. No adapter edits its own manifest, and the policy adapter may never raise its own authority — only the root human principal can.

6. **Four verbs, not read and write.** `observe` (receive events), `request` (emit a request that may actuate), `configure` (change its own settings) and `admin` (change grants or install). Agents default to `observe`; `request` is a separate, explicit grant; `configure` and `admin` are human-only.

7. **Make `ask` auditable and finite.** An approval carries the requesting principal, the exact request, the grant epoch, an expiry and the approving human, and is single-use; timeout means deny. Rate limits and cooldowns belong on actuator grants, so a looping flow cannot cycle a relay or an HVAC unit.

8. **Agents get derived, expiring, task-scoped grants.** Create an agent principal per task from the human's grant: named schemas it may read (not whole subtrees), actions it may request, an action or spend budget, an expiry, and no egress except the model endpoint. Bind subscriptions to the grant epoch so revocation kills in-flight work.

9. **Refuse model output to irreversible actions without a human.** Mark irreversible actions — locks, garage doors, alarm arming, ovens, car unlock and start, payments — and require an approval event when the request is `llm_derived` and any cause is `external_untrusted`. Treat model-level filtering as defence in depth, never as the control [14][15].

10. **Keep the trifecta out of every principal.** No adapter should hold private-data read, untrusted-content ingest and arbitrary egress at once [15]. For the LLM adapter: read only the schemas granted, act only through request events, reach only the model API. A use case that needs to fetch a web page is a separate adapter with its own grant and no access to private schemas.

11. **State sandbox tiers as policy.** Third-party adapters run as WASM components with WASI capabilities, or out of process under an OS sandbox; never in-process [7][8]. First-party adapters may be in-process but still hold only manifest grants. Anything using FFI, native libraries or subprocesses is equivalent to full trust and must be labelled so at install, as Deno concludes of the same features [6].

12. **Sign artifacts and serve a signed index.** Sign adapter bundles and releases with Sigstore keyless signing tied to the CI identity, and verify identity, issuer and log inclusion at install [17][18]. Serve the registry index with TUF metadata — root, targets, snapshot, timestamp, thresholds and expiry, client-shipped root keys — so rollback, freeze and mix-and-match are rejected [19][20]. Signing proves who built it, not that it is safe [21], so pair it with the capability-diff gate and a per-version manifest hash.

13. **Audit as events, not a log file.** Grant decisions, approvals, installs, denials and actuating requests should be events with the causality envelope, kept by whichever storage adapter is installed. `ephemeral` schemas never reach storage or an LLM adapter, even under a wildcard subscription.

## Open questions

1. **Is a grant a checked pattern or a held handle?** Options: keep patterns checked by the bus; mint per-route handles bound to a grant epoch and make those the only way to emit or subscribe; go fully object-capability. **Recommendation:** patterns as the policy language, epoch-bound handles as enforcement. It gives exact revocation and clean audit without an object graph in the core, but it touches Grant and Route, so it needs a decision record.

2. **Can a community adapter ever run in-process?** **Recommendation:** no. If performance demands it, require reproducible builds, Sigstore verification and a separate "trusted" tier, surfaced in the install prompt rather than a document.

3. **Who approves an `ask`, and what happens when nobody is home?** Options: deny on timeout; allow a pre-authorised standing grant with rate limits; queue until someone answers. **Recommendation:** deny on timeout, plus a standing approval for one action and a stated window ("open the garage for 30 minutes").

4. **What is the first-install posture?** Options: deny all egress and observe-only bus access until setup completes, or a permissive learning mode that records and asks later. **Recommendation:** deny egress, observe-only, ask on the first actuation per adapter. It matches "the server knows nothing by default" and Deno's prompt-on-first-use behaviour [6].

5. **Does an agent act as the human or as itself?** Options: reuse the human's principal with a narrower grant, or create an agent principal with a signed delegation. **Recommendation:** its own principal plus delegation, so audit says "agent A, acting for person B" and revoking the agent leaves the human's grants intact. Reusing the human's identity is how confused deputies are made.

6. **Who owns the list of irreversible actions?** Options: a schema annotation set by the adapter, a policy-owned list, or both. **Recommendation:** policy-owned, seeded from schema annotations and reviewed at install. An adapter that marks its own actions safe can opt out of the check by omission.

7. **How is the registry governed?** Options: a single signing key; Sigstore keyless only; Sigstore plus TUF index metadata. **Recommendation:** Sigstore for artifacts, TUF for the index, offline threshold-held root keys once Totem runs its own registry. Who holds those keys is a company decision.

8. **Does trust cross a federation bridge?** When two Totems connect, options are to pass grants through, attenuate at the bridge, or treat the peer as a distinct principal. **Recommendation:** attenuate at the bridge and mark remote events `external_untrusted` until the peer is explicitly paired, with a decision record because it touches principle 3 ([PRINCIPLES.md](../../PRINCIPLES.md)) and the path model.

9. **What does the Home Assistant bridge do about integration permissions?** Unmodified HA Python integrations hosted by a bridge would run with the bridge's authority, not per-integration grants [10]. Options: accept and document it, run each integration in its own process, or refuse to host arbitrary integrations. **Recommendation:** accept it for a compatibility bridge, give the bridge a narrow grant and no egress beyond the HA instance, and say plainly that bridged HA integrations are not sandboxed.

## Sources

1. Mark Miller, "From Objects to Capabilities", erights.org — http://www.erights.org/elib/capability/ode/ode-capabilities.html
2. Fuchsia, "Secure" (design principles), last updated 2025-02-28 — https://fuchsia.dev/fuchsia-src/concepts/principles/secure
3. Fuchsia, "Capabilities", last updated 2026-10-23 — https://fuchsia.dev/fuchsia-src/concepts/components/v2/capabilities
4. Fuchsia, "Sandboxing", last updated 2026-10-12 — https://fuchsia.dev/fuchsia-src/concepts/process/sandboxing
5. Fuchsia, "Rights" — https://fuchsia.dev/fuchsia-src/concepts/kernel/rights
6. Deno, "Security and permissions" — https://docs.deno.com/runtime/fundamentals/security/
7. WebAssembly WASI, "Capabilities in WASI" — https://github.com/WebAssembly/WASI/blob/main/docs/Capabilities.md
8. Wasmtime, "Security" — https://docs.wasmtime.dev/security.html
9. Home Assistant, "Security" (policy and advisory list, advisories through 2026-10-29; documentation version 2026.11.3) — https://www.home-assistant.io/security
10. Home Assistant Contributors, "How Home Assistant handles trust", last updated 2026-10-12 — https://contributors.home-assistant.io/security/how-it-works/
11. Home Assistant, "Security audits of Home Assistant", 2023-10-19 — https://www.home-assistant.io/blog/2023/10/19/security-audits-of-home-assistant/
12. Home Assistant Contributors, "How authentication works" — https://contributors.home-assistant.io/core/internals/auth/
13. Home Assistant, "Authentication providers" — https://www.home-assistant.io/docs/authentication/providers/
14. OWASP GenAI Security Project, "LLM01:2025 Prompt Injection" — https://genai.owasp.org/llmrisk/llm01-prompt-injection/
15. Simon Willison, "The lethal trifecta for AI agents", 2025-06-16 — https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/
16. Model Context Protocol, "Security Best Practices" (2025-06-18 specification) — https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices
17. Sigstore, "Overview" — https://docs.sigstore.dev/about/overview/
18. Sigstore, "Security Model" — https://docs.sigstore.dev/about/security/
19. The Update Framework, "Specification", version 1.0.37, last modified 2026-10-08 — https://theupdateframework.github.io/specification/latest/
20. The Update Framework, "Overview" — https://theupdateframework.org/docs/overview/
21. npm, "Generating provenance statements", last edited 2026-05-04 — https://docs.npmjs.com/generating-provenance-statements
22. RustSec Advisory Database — https://rustsec.org/
