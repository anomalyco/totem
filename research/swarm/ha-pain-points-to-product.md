# Home Assistant Pain Points to Totem Product Blueprint (2024-2026)

**Status:** research proposal, 2026-12-01. Fan-in of six field-research tracks (household and mobile, upgrades and operations, automations and debugging, onboarding and dashboards, voice and AI, developers and Marketplace) plus the baseline in [research/topics/26-ha-pain-points.md](../topics/26-ha-pain-points.md). Judged against [PRINCIPLES.md](../../PRINCIPLES.md), [RULES.md](../../RULES.md) and the six primitives in [research/PRIMITIVES.md](../PRIMITIVES.md). Nothing here is decided until the founders sign a decision record.

**How to read it.**

- **Vocabulary.** Totem is described with adapter, flow, thing, event, path, schema, route, grant. Home Assistant (HA) is described with its own words (integration, entity, device, automation, Lovelace, HACS, Marketplace) because that is what its users say.
- **Evidence labels.** *Aggregate* means a count read from a public page, API or analytics file (votes, views, installs). *Anecdote* means one person's report; it shows a failure mode exists, not how often. *Target* means a Totem budget we intend to measure; nothing in this document is a benchmark result.
- **Sources.** Every URL was retrieved by a research track or by topic 26 on or before 2026-12-01. None was added or altered here. Vote and view counts drift.
- **Clean room (Principle 12).** Every schema, event and API sketch below is an original design and has not been compiled. No code from any other project is reproduced; HA behaviour is described in our own words.
- **Path examples** use a `/house/...` root, as [architecture.md](./architecture.md) does, so the public-repo privacy lint never sees a false positive.
- **Pain IDs.** `P01` to `P20` are the ranked top 20. `L01` to `L10` are long-tail pains that still shape the design. Backlog items are `TOT-001` to `TOT-030`.

## Contents

1. Executive thesis: why "HA in Rust" fails, and how Totem wins
2. Top 20 real user pain points ranked by frequency × severity
3. Pain-to-killer-feature matrix
4. The "10-minute first-run magic" spec
5. Concrete engineering backlog ordered by user impact
6. Verified primary sources

---

## 1. Executive Thesis: Why "HA in Rust" Fails — And How Totem Wins

### 1.1 What the six tracks found

Home Assistant is not failing for lack of demand: 749,225 installations reported opt-in analytics on 2026-12-01 and the Open Home Foundation claims more than two million ([analytics](https://analytics.home-assistant.io/current_data.json), [annual report](https://www.openhomefoundation.org/blog/the-first-of-many-our-2025-annual-report/)). It is failing the people who did not install it, and the people who build for it. The six tracks agree on one finding: **none of the top 20 pains is a throughput problem.**

| Track | Headline finding | What a faster core would change |
| --- | --- | --- |
| Household and mobile | The permission request has 1,540 votes and survived three "What the heck?!" (WTH) cycles; the phone reloads the whole dashboard when it moves between Wi-Fi and cellular; presence is one string on one entity | Nothing. These are authority, client-contract and modelling problems |
| Upgrades and operations | 243 documented backward-incompatible changes across 23 monthly releases; one shared Python environment; backups nobody can verify; radios that need re-pairing | Faster compression of a backup nobody can read |
| Automations and debugging | Five stored traces per automation; state is a string; `unavailable` is a state value that triggers real actions; no dry-run | Nothing. The evidence is discarded by policy, not by slowness |
| Onboarding and dashboards | The entity ID is the display slug, the foreign key and the statistics key; a dashboard is a hand-built document; setup is reported at 10 to 40 hours | Nothing. The identity model and the document model stay the same |
| Voice and AI | Wake-word accuracy is a dataset problem; satellite arbitration is a race; an LLM gets a global entity list and a write handle; the house never proposes anything | Milliseconds off a multi-second chain |
| Developers and Marketplace | Core stopped accepting new integrations on 2026-12-01; the Marketplace has no sandbox, no signatures and no discovery | A faster host for unconfined code is more dangerous, not less |

A Rust rewrite that keeps the entity registry, the global permission bit, the shared process and the dashboard document inherits every row of that table. Speed is table stakes. The product is **identity, authority, isolation, causality and initiative**.

### 1.2 The 1 December 2026 inflection point

Three things became true in the four weeks before this document:

1. **2026.11 folded HACS into Core as the Marketplace** and, in the same release, changed how every entity's display name is composed. The release documents 45 backward-incompatible changes ([release notes](https://www.home-assistant.io/blog/2026/11/04/release-202611/), counted in topic 26). The naming thread reached 208 posts.
2. **On 2026-12-01 Core stopped accepting new integrations.** The maintainers' stated reason is capacity: reviews take weeks or months and most open pull requests add an integration. New integrations go to the Marketplace; entry to Core is by curation with no application process ([announcement](https://contributors.home-assistant.io/blog/2026/12/01/new-integrations-go-to-the-marketplace/)).
3. **The Marketplace is, by its own description, unaudited code inside the server.** Its documentation says the content can access the home, the data and the host; the pull request that added it says nothing installed is covered by signatures or checksums; and the freeze announcement concedes Marketplace integrations do not get network discovery ([Marketplace docs](https://www.home-assistant.io/integrations/marketplace/), [PR #183502](https://github.com/home-assistant/core/pull/183502)).

So from today the only door for new hardware support in the largest smart-home platform is a store with full host access, no integrity check and worse onboarding than the code it replaces. That is the strongest evidence for Totem's adapter-first thesis and the sharpest warning about it: **making every adapter first-class only works if isolation, discovery, conformance and trust move with the code.** Totem has to ship those on day one, or it repeats the freeze with nicer words.

### 1.3 The five structural bets

| # | Bet | One-line statement | Pains it removes | Why HA cannot copy it cheaply |
| --- | --- | --- | --- | --- |
| 1 | **Identity** | A thing is an immutable id; names, rooms and hardware are mounts on it | P04, P05, P06, P17 | The entity ID is the join key for automations, dashboards, templates, voice and long-term statistics |
| 2 | **Authority** | Every event is checked against a grant on the bus; people, guests, adapters and agents are all principals; provenance travels with causality | P01, P15, P18, P07 | A forum regular's summary of the retrofit: it "touches absolutely every piece of code" ([WTH 2026](https://community.home-assistant.io/t/wth-cant-i-control-what-other-users-can-access-rbac/1030886)) |
| 3 | **Isolation** | Every adapter runs out of process or in WASM with its own dependency closure, its own upgrade and its own rollback | P08, P09, P14, P15 | Integrations are Python modules imported into one process with one package set |
| 4 | **Causality** | The event stream is the truth; why, replay, dry-run, restore and health are queries over it | P10, P11, P12, P16, P20 | State is a volatile string map; traces are a five-slot ring per automation; the recorder is a side effect |
| 5 | **Initiative** | Clients are views the server composes; the agent proposes names, rooms, views and flows with evidence and asks before it acts | P05, P06, P13, P19, P03 | The product's unit of progress is user homework: rename, assign, expose, template, card |

The rest of this document turns those five bets into requirements, a first-run script and a backlog.

---

## 2. Top 20 Real User Pain Points Ranked by Frequency x Severity

### 2.1 Scoring method

- **Frequency (1–5):** how often a household or builder meets the pain. 5 is daily or on every release; 3 is a few times a year; 1 is rare.
- **Severity (1–5):** what breaks when it happens. 5 is physical consequence, lockout, data loss or a household member giving up; 3 is friction with a workaround.
- **Score:** F × S. The track reports scored within their own track; scores here were re-normalised across all six, so several differ from the raw reports (for example, backups are scored 4 × 5 here because the failure is felt at restore time, not daily).
- **Ties** are broken first by household blast radius (does it hit the person who did not set the system up?), then by onboarding and retention impact.
- **Track codes:** WAF household and mobile, OPS upgrades and operations, AUTO automations and debugging, ONB onboarding and dashboards, VOICE voice and AI, DEV developers and Marketplace.

### 2.2 Master table

| Rank | Pain Point | Track | Primary Persona | Freq (1-5) | Sev (1-5) | Score (F×S) | Verified Primary Sources | Totem Antidote (1 line) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | **P01** Everyone is an admin or a ghost: no per-person, per-room or expiring access | WAF | Partner, children, guests, helpers | 5 | 5 | 25 | [RBAC thread](https://community.home-assistant.io/t/rbac-role-based-access-control-users-groups-rights/467158), [WTH 2024](https://community.home-assistant.io/t/wth-no-access-control/802297), [house-sitter](https://community.home-assistant.io/t/how-do-i-give-temporary-access-to-a-house-sitter/1020239) | Grants on the bus with time windows, issued by QR in under 30 seconds |
| 2 | **P02** The phone cannot open the front door: remote-access roulette, reload on network change, white screens | WAF, OPS | Whoever is standing outside | 5 | 5 | 25 | [WTH handoff](https://community.home-assistant.io/t/wth-is-transitioning-from-internal-to-external-in-the-app-rocky/1030937), [iOS #3476](https://github.com/home-assistant/iOS/issues/3476), [iOS #5480](https://github.com/home-assistant/iOS/issues/5480) | One logical session over LAN and relay, cache-first paint, requests with visible pending state |
| 3 | **P03** Presence is one boolean that lies: stuck "home", wrong-room occupancy | WAF | Whole household | 5 | 5 | 25 | [Android #6199](https://github.com/home-assistant/android/issues/6199), [2027.5 tracker change](https://community.home-assistant.io/t/device-tracker-changes-in-2027-5-what-to-do/1009691), ["Home Annoyance"](https://community.home-assistant.io/t/wth-doesnt-ha-use-total-home-headcount-and-people-tracking-to-sanity-check-room-presence/1031396) | Fused presence with confidence, staleness and an honest `unknown` |
| 4 | **P04** Identity is welded to names and hardware: renames, the 2026.11 naming change and replacements break dashboards, automations and history | ONB, OPS, WAF | Owner; then everyone using the dashboards | 5 | 5 | 25 | [WTH rename](https://community.home-assistant.io/t/wth-changing-entity-id-breaks-automations-and-other-references/1030958), [WTH naming](https://community.home-assistant.io/t/wth-are-you-forcing-naming-schemes-on-us/1031048), [WTH replace](https://community.home-assistant.io/t/wth-can-i-not-replace-devices-with-new-ones-easily/1031248) | Immutable thing id; names and rooms are mounts; replacement is an explicit, previewed migration |
| 5 | **P05** The setup tax: 10–40 hours of naming, areas, labels, hiding entities and vendor developer portals | ONB | New user | 5 | 4 | 20 | [setup-time guide](https://www.revimote.com/guides/home-assistant-vs-ecosystem-platform/), [120-hour post](https://community.home-assistant.io/t/wth-why-cant-i-have-an-easy-way-without-going-through-many-menus-to-expose-hide-entities-on-google-home/814173), [Nest setup](https://www.home-assistant.io/integrations/nest) | Discovery, clean names and rooms proposed by the agent and approved in one tap |
| 6 | **P06** Dashboards are hand-built documents: a wall by default, a custom-card tax to fix, 15–20 s on phones | ONB, WAF | Partner, new user | 5 | 4 | 20 | ["Dashboards. WTF!"](https://community.home-assistant.io/t/dashboards-wtf/968644), [frontend #20728](https://github.com/home-assistant/frontend/issues/20728), [2026.11 notes](https://www.home-assistant.io/blog/2026/11/04/release-202611/) | A view is a standing query the server composes per client; no layout file |
| 7 | **P07** Notifications address devices, not people; they fail silently and hit a daily cap | WAF | Whole household | 5 | 4 | 20 | [WTH notify](https://community.home-assistant.io/t/wth-notifying-people-is-hard/1030879), [iOS #5790](https://github.com/home-assistant/iOS/issues/5790), [companion FAQ](https://companion.home-assistant.io/docs/troubleshooting/faqs/) | Notify a person path; reliable route with ack, escalation and a visible dead letter |
| 8 | **P08** The hub is a single point of failure: restarts, failed updates, "what happens if I die?" | WAF, OPS | Non-technical occupant | 4 | 5 | 20 | ["What happens if I die?"](https://community.home-assistant.io/t/what-happens-if-i-die/1028411), [WTH restarts](https://community.home-assistant.io/t/wth-do-we-still-need-to-restart-ha-that-often/1031065), [core #188626](https://github.com/home-assistant/core/issues/188626) | Per-adapter blast radius, retained last values, a declared house-without-the-brain mode |
| 9 | **P09** The monthly breaking-change train and update anxiety | OPS | Owner | 5 | 4 | 20 | [release notes index](https://www.home-assistant.io/blog/categories/release-notes/), [48 releases a year](https://community.home-assistant.io/t/wth-48-releases-a-year-a-plea-for-update-profiles/1031101), [forward plans](https://community.home-assistant.io/t/wth-is-ha-community-not-better-involved-in-forward-plans-before-too-late/1035824) | Versioned schemas, per-adapter channels, replay preflight that names the flows that would change |
| 10 | **P10** "Why did the hallway light turn on at 02:14?" has no answer | AUTO | Owner; partner asking the owner | 5 | 4 | 20 | [testing docs](https://www.home-assistant.io/docs/automation/testing/), [WTH traces](https://community.home-assistant.io/t/wth-are-automation-traces-so-difficult-to-read/1035530), [no apparent cause](https://community.home-assistant.io/t/wth-why-do-some-activities-have-no-apparent-cause/1035121) | Causality is in every event envelope; "why" is a graph walk any client can render |
| 11 | **P11** Automations fail silently and nothing says the house is broken | AUTO | Owner | 5 | 4 | 20 | [WTH proactive](https://community.home-assistant.io/t/wth-does-home-assistant-not-proactively-tell-me-when-something-is-not-working/1031061), [WTH notify on failure](https://community.home-assistant.io/t/wth-can-t-i-get-notified-when-an-automation-fails/1032949), [WTH broken home](https://community.home-assistant.io/t/wth-can-t-home-assistant-tell-me-when-my-home-automation-is-broken/1033515) | Failure is an event; every route has health; one house-health digest |
| 12 | **P12** Ghost triggers and lost timers: `unavailable`, restarts and run modes actuate real hardware | AUTO | Owner; whoever is home when the gate opens | 4 | 5 | 20 | [WTH unavailable](https://community.home-assistant.io/t/wth-why-is-ignoring-unknown-unavailable-states-so-difficult/809914), [gate opens alone](https://community.home-assistant.io/t/gate-opens-alone-after-ha-start/896566), [modes docs](https://www.home-assistant.io/docs/automation/modes) | Availability is event quality, not a value; timers are durable events; concurrency is declared |
| 13 | **P13** The Jarvis gap: the house never notices and never proposes | VOICE | Whole household | 5 | 4 | 20 | [2025 roadmap](https://www.home-assistant.io/blog/2025/05/09/roadmap-2025h1/), [WTH 2020](https://community.home-assistant.io/t/wth-why-ha-doesnt-predict-my-wishes/220481), [Pattern Pilot](https://github.com/Igypop78/pattern-pilot) | A patterns adapter emits evidence-backed proposals; a trust ladder goes propose, shadow, ask, allow |
| 14 | **P14** Community code breaks on every core bump: one process, one dependency set, forced Python jumps | OPS, DEV | Owner; integration author | 5 | 4 | 20 | [core #149288](https://github.com/home-assistant/core/issues/149288), [alexa_media #3617](https://github.com/alandtse/alexa_media_player/issues/3617), [dependency FAQ](https://www.home-assistant.io/faq/problems-with-dependencies/) | Per-adapter dependency closure and runtime; a failed install touches one adapter |
| 15 | **P15** The only door for new hardware support is unsandboxed, unsigned Marketplace code with no discovery | DEV | Every user of community code | 4 | 5 | 20 | [Marketplace docs](https://www.home-assistant.io/integrations/marketplace/), [PR #183502](https://github.com/home-assistant/core/pull/183502), [freeze post](https://contributors.home-assistant.io/blog/2026/12/01/new-integrations-go-to-the-marketplace/) | Signed adapters, manifest grants enforced at the sandbox, discovery as a public schema |
| 16 | **P16** Backups and history are one fragile monolith: key trap, multi-hour restores, recorder I/O storms | OPS | Owner on the worst day | 4 | 5 | 20 | [backup thread](https://community.home-assistant.io/t/2025-1-backing-up-into-2025/821339), [restore WTH](https://community.home-assistant.io/t/wth-does-restoring-a-full-backup-take-soooooooooo-long/805332), [recorder docs](https://www.home-assistant.io/integrations/recorder/) | Small verifiable export, restore with a progress cursor, storage as a budgeted removable adapter |
| 17 | **P17** Radios eat weekends: Zigbee re-pairing, Z-Wave NVM migration, Thread commissioning | OPS | Owner | 4 | 5 | 20 | [~120 devices lost](https://community.home-assistant.io/t/catastrophic-zigbee2mqtt-failure/924788), [NVM migration](https://community.home-assistant.io/t/zooz-800-to-zwa-2-migration/949117), [Thread error](https://community.home-assistant.io/t/thread-border-router-required-error-when-setting-up-matter-device-on-ios-app/765161) | Portable network map separate from thing identity; commissioning state as events; staged radio firmware |
| 18 | **P18** An LLM with ambient authority: wrong-target actuation, context flood, prompt injection | VOICE | Anyone who connected an AI | 4 | 5 | 20 | [LLM docs](https://www.home-assistant.io/integrations/llm/), [auto-exposure WTH](https://community.home-assistant.io/t/wth-are-all-new-entities-exposed-to-assist-by-default/803889), [injection research](https://arxiv.org/html/2508.12175) | Agents are principals with scoped grants; two-phase actuation; provenance blocks untrusted text from actuators |
| 19 | **P19** Voice fails the family at the front end: wake-word bias, arbitration race, self-hearing, 5–10 s waits, rigid sentences | VOICE | Partner, children, non-native speakers | 4 | 4 | 16 | [weak mic thread](https://community.home-assistant.io/t/home-assistant-voice-preview-edition-weak-mic/814551), [core #157762](https://github.com/home-assistant/core/issues/157762), [architecture #1540](https://github.com/home-assistant/architecture/discussions/1540) | Every voice stage is a swappable adapter emitting quality-bearing events under one deadline |
| 20 | **P20** Authoring is unsafe and untestable: no dry-run, stringly-typed templates, the editor eats comments, no version history | AUTO | Power user; anyone pasting LLM output | 4 | 4 | 16 | [WTH comments](https://community.home-assistant.io/t/wth-comments-disappear-from-yaml-editor/802437), [WTH mock](https://community.home-assistant.io/t/wth-can-t-we-still-mock-our-automation/1031122), [WTH templates](https://community.home-assistant.io/t/wth-are-templates-so-hard-to-use/1032016) | Flow revisions are events; typed schemas instead of templates; replay and shadow mode before promotion |

**Reading the ranking.** Ranks 1–4 all score 25 and all hit people who never opened the settings page. Ranks 5–18 score 20; the order inside that band follows the tie-break (first-run and household pains first, then trust and operations, then builder-facing). Ranks 19–20 score 16 because their audience is narrower, not because they hurt less when they happen.

### 2.3 Detailed pain cards

Each card has three parts: what users live with and why HA produces it, the verified sources, and the exact Totem requirement.

---

#### P01 — Everyone is an admin or a ghost (25)

**Raw user reality and HA root cause**

- *Aggregate:* the 2022 role-based access thread has 1,540 votes, 48,360 views and 285 posts; the 2024 WTH has 905 votes; the 2026 WTH gathered 633 votes in a month. The demand survived three WTH cycles.
- A parent of a 6- and a 12-year-old wants a locked-down phone app; the same account reaches everything. The 2024 WTH author notes that hidden UI is not security because a browser's developer tools reach the same API.
- Guest access is a do-it-yourself project. A 2022 Airbnb host never built it; in August 2026 a homeowner trying to give a dog sitter one week of lights without garage access concluded it was "way too involved" and left the lights manual (*anecdote*). Every guest path needs an account, a password, an app install and manual cleanup.
- Tightening without a capability model moves the pain to the family: in 2026.10 `mqtt.publish` became admin-only and household members' dashboard buttons that ran pre-written scripts stopped working (27-post thread).
- Voice makes it worse: satellites are not signed in, so HA cannot tell who is speaking (see P18), and a 2024 WTH asks why children can trigger any voice command.
- **Root cause:** HA has a low-level policy layer but the unit of access is a user account with global scope. Permission checks were not part of the original call path, so every integration, card and blueprint would have to be made safe after the fact. Workarounds (kiosk mode, hidden sidebars, per-person dashboards) hide UI, not capability.

**Verified primary URLs**

- https://community.home-assistant.io/t/rbac-role-based-access-control-users-groups-rights/467158
- https://community.home-assistant.io/t/wth-no-access-control/802297
- https://community.home-assistant.io/t/wth-cant-i-control-what-other-users-can-access-rbac/1030886
- https://community.home-assistant.io/t/home-assistant-2026-10-mqtt-permission-changes-are-breaking-non-admin-dashboards-this-is-unacceptable/1030795
- https://community.home-assistant.io/t/wth-is-there-no-guest-visitor-function/467351
- https://community.home-assistant.io/t/how-do-i-give-temporary-access-to-a-house-sitter/1020239
- https://community.home-assistant.io/t/a-simpler-way-for-guest-mode/225170
- https://community.home-assistant.io/t/set-user-permissions-on-all-dashboards/331905
- https://community.home-assistant.io/t/wth-can-the-kids-trigger-any-voice-command/809586
- https://community.home-assistant.io/t/wth-does-every-integration-get-the-keys-to-my-whole-house/1033549

**Exact Totem requirement**

- **Product.** Four role templates ship as data (adult, child, guest, helper). A guest or helper needs no account and no app: a one-time capability link opens a web client holding only that grant. Children cannot emit requests on safety-critical schemas regardless of which client they use.
- **UX.** Issue or revoke access on one screen in under 30 seconds (*target*). A "who can do what" matrix per room and a live "who has access right now" list. A denied tap says who can approve it and offers to ask them.
- **Architecture.** A grant is `(principal, path pattern, schema pattern, action, effect allow|deny|ask, constraints)`. Constraints gain `not_before`, `not_after`, a weekly recurrence and a use count (TOT-008). Expiry is evaluated by the grant checker against the bus clock and emits `grant.expired@1`. A person's clients are child principals holding at most a subset of the person's grants (PRIMITIVES invariant 8). Scripts and flows run with their own grants, so a household member can press a button that triggers a flow without holding the flow's wider grant: the request they emit is the thing that is checked. Guest presence is observable (`grant.issued@1`, `grant.expired@1`) so flows can react.

---

#### P02 — The phone cannot open the front door (25)

**Raw user reality and HA root cause**

- The 2026 WTH on moving between the internal and external URL has 67 votes. One post was written by the account holder's wife: she walks into the garden, loses Wi-Fi, the app reloads to the default dashboard, and she waits in the cold to close the garage. Another user arrives home, the phone joins Wi-Fi as they reach for the garage button, and the app reloads for ten seconds. A parent reports a child's phone regularly banned by the server during these transitions (*anecdotes*).
- iOS issue #3476 (open since 2025) measured **9 minutes 7 seconds** of silence after leaving Wi-Fi, a missed geofence exit and a 590 m jump on reconnect; a control phone with only the cloud URL behaved correctly (*one reporter's measurement*). iOS #5480 (open) is a permanent blank screen caused by the app restoring a malformed saved path on every retry. iOS #5542 (open) ties multi-second freezes to reconnect races with about 3,200 states and a roughly 2 MB state payload.
- Switching depends on invisible preconditions: an SSID list, always-on precise location permission and a security-level choice. Since 2024.12 the app no longer falls back to the internal URL. Android #5013 (home unreachable during an ISP outage because the phone preferred mobile data) was closed as working as designed.
- Getting remote access at all is a nine-option comparison table: port forwarding, dynamic DNS, reverse proxies, VPN meshes, tunnels or a subscription. The certificate add-on does not renew by itself; a DuckDNS add-on regression in August 2025 broke wildcard certificates and a follow-on bug triggered issuer rate-limit lockouts; users report DuckDNS outages.
- **Root cause:** two base URLs mean two browser origins, so the webview cannot carry its session across the switch and must reload; the UI is a single-page app that re-fetches, re-authenticates, re-subscribes and re-renders everything; and connection identity is a URL, not a session.

**Verified primary URLs**

- https://community.home-assistant.io/t/wth-is-transitioning-from-internal-to-external-in-the-app-rocky/1030937
- https://github.com/home-assistant/iOS/issues/3476
- https://github.com/home-assistant/iOS/issues/5480
- https://github.com/home-assistant/iOS/issues/5542
- https://github.com/home-assistant/iOS/issues/4419
- https://github.com/home-assistant/iOS/issues/3259
- https://github.com/home-assistant/android/issues/5013
- https://github.com/home-assistant/frontend/issues/51365
- https://companion.home-assistant.io/docs/troubleshooting/networking/
- https://companion.home-assistant.io/docs/getting_started/connection-security-level/
- https://community.home-assistant.io/t/wth-is-there-no-option-to-set-multiple-urls-for-the-ha-server-on-companion-app/808730
- https://community.home-assistant.io/t/duckdns-and-expired-certificates-the-date-of-the-home-assistant-certificate-is-invalid-please-review-the-home-assistant-certificate/616030
- https://community.home-assistant.io/t/how-do-i-automatically-renew-lets-encrypt-certificate-automatically/886968
- https://github.com/home-assistant/addons/issues/4113
- https://github.com/home-assistant/addons/issues/4119
- https://community.home-assistant.io/t/remote-access-duckdns-not-working-anymore-both-web-app/920166
- https://smarthomescene.com/top-picks/best-home-assistant-remote-access-methods-compared/
- https://smarthomeentry.com/en/nabu-casa-vs-cloudflare-tunnel
- https://www.nabucasa.com/link/

**Exact Totem requirement**

- **Product.** Remote access works at the end of the first 90 seconds with no port forwarding, certificate, dynamic DNS or reverse proxy. The three most-used household actions work from a cold app start on a bad network.
- **UX.** No URL is ever shown. Tiles paint from cache with an "as of" age until reconciled. A tapped control shows sent, accepted, done or an honest failure. A view that fails to render falls back to a known-good view instead of retrying forever.
- **Architecture.** Link adapters (LAN and relay) expose one logical session whose identity is the client key and its grant, not an origin (TOT-013). The client races candidates in parallel and migrates between them without tearing down subscriptions. The relay carries ciphertext only; keys are pinned from the claim QR, so there is no certificate lifecycle for a user to manage. Controls are request events with `correlation_id` and `deadline_ms` on reliable routes (TOT-002); last values come from retained schemas (PRIMITIVES invariant 5). Budget: tappable controls within 200 ms of cold start from cache, reconciled state within 1 s on cellular (*targets*, measured in CI on a three-year-old phone class).

---

#### P03 — Presence is one boolean that lies (25)

**Raw user reality and HA root cause**

- Leaving: a 2024 poster drove away, nothing armed for ten minutes, and the app still said home after fifteen (*anecdote*). Android #6199 (open, updated November 2026): all permissions granted, tracker stuck at the last location, garage-on-arrival broken. iOS #4704 (closed): the phone's own history was right while the server's tracker stayed stale after 2026.5 and 2026.6.
- A person entity that always shows home turned out to depend on external reachability and on which stationary devices were attached to the person: tribal knowledge no household member would guess.
- The community's fix is being removed: `device_tracker.see` is deprecated for removal in 2027.5, and an 81-post thread of people running composite trackers (Wi-Fi plus GPS plus ping) has no migration path.
- Inside the house: a couple sitting together watched the office lights turn on across the house; the partner's verdict was that the product should be called "Home Annoyance" (*anecdote, WTH 2026*). The suggested remedy is to hand-build a Bayesian sensor.
- **Root cause:** presence is one state string on one entity fed by one integration, with no fusion, confidence, staleness deadline or per-source quality. Room occupancy sensors are treated as ground truth with no house-level consistency check.

**Verified primary URLs**

- https://community.home-assistant.io/t/remote-access-2025/798472
- https://github.com/home-assistant/android/issues/6199
- https://github.com/home-assistant/iOS/issues/4704
- https://github.com/home-assistant/iOS/issues/2602
- https://community.home-assistant.io/t/ha-geo-location-tracking-is-not-working/913739
- https://community.home-assistant.io/t/device-tracker-changes-in-2027-5-what-to-do/1009691
- https://community.home-assistant.io/t/wth-doesnt-ha-use-total-home-headcount-and-people-tracking-to-sanity-check-room-presence/1031396
- https://community.home-assistant.io/t/wth-do-not-all-integrations-support-intermittent-presence/1031144
- https://community.home-assistant.io/t/wth-area-based-presence-handled-by-ha-for-nice-dashbord-and-easy-automation/808029

**Exact Totem requirement**

- **Product.** A presence adapter ships in the box. It never says "home" when it does not know. Alarm, lock and garage flows refuse to act on low-confidence presence without a human confirmation.
- **UX.** A person chip reads "Sam: home (phone on Wi-Fi 40 s ago, front door 2 min ago)" or "Sam: unknown (phone silent 14 min)". A one-tap "that was wrong" on any presence-driven action writes a labelled event.
- **Architecture.** Sources emit `presence.observation@1 {person, source, zone, accuracy_m, confidence, source_time}`; the adapter emits retained `presence.fused@1 {person, zone: home|away|unknown, confidence, basis[], stale_after}` using hysteresis, dwell time, multi-source voting and a staleness deadline per source (TOT-010). Room occupancy is a derived schema with confidence; contradictions against headcount emit `anomaly.detected@1` instead of actuating. Grants on safety-critical schemas can require `confidence >= threshold`. Precise location may be declared ephemeral so storage and LLM adapters never receive it (PRIMITIVES invariant 11). A new phone is a new thing; the person's path does not change.

---

#### P04 — Identity is welded to names and hardware (25)

**Raw user reality and HA root cause**

- **Rename.** Accepting the "rename entities too?" prompt kills every card and automation that pointed at the old ID, and history starts over; the forum answer is that this is by design. The 2026 WTH on it has 270 topic votes. A 2026.6 change that recreated IDs with an area prefix produced doubled prefixes and a 272-comment issue.
- **Forced naming.** 2026.11 composes display names from device plus entity name and announces the `friendly_name` attribute for deprecation. IDs did not change, but labels did, everywhere: the WTH thread has 151 topic votes, 208 posts and about 5,700–5,900 views. One user reports 68 devices and more than 1,000 entities renamed and "99%" of dashboards and automations broken (*anecdote; a maintainer disputes part of it*). A Tile-card regression prefixed every tile with its device name; one commenter reports 25,000 entities (*anecdote*). HA's own survey found 37 of the top 60 custom cards (64% of downloads) needed changes.
- **Earlier instance.** In 2025.5 ESPHome entity names gained the device-name prefix as part of that integration's quality-tier work; users with thousands of entities reported their naming structure disrupted.
- **Replacement.** A dead switch is replaced; the old entity ID is still reserved, the new one gets a `_2` suffix, and every reference points at the dead one. Long-term statistics are keyed by entity ID, so an energy monitor swap loses the history (*anecdotes: years of solar data; 30 entities remapped after a battery replacement*). The foundation's roadmap item for replacement is still a draft scoped to identical hardware.
- **The request Totem already answers.** A 2026 WTH asks HA to model the actual thing (a washing machine) separately from the hardware that makes it smart.
- **Root cause:** the entity ID is at once the human slug, the foreign key for automations, templates, dashboards and voice, and the statistics key. Display-name composition lives in core and in every card's rendering path with no versioned contract.

**Verified primary URLs**

- https://community.home-assistant.io/t/wth-changing-entity-id-breaks-automations-and-other-references/1030958
- https://community.home-assistant.io/t/rename-of-device-containing-breaks-automations-and-dashboards/875262
- https://github.com/home-assistant/core/issues/173125
- https://www.home-assistant.io/docs/configuration/customizing-entities/
- https://community.home-assistant.io/t/wth-are-you-forcing-naming-schemes-on-us/1031048
- https://community.home-assistant.io/t/naming-things/1030874
- https://www.home-assistant.io/blog/2026/11/03/naming-things-in-home-assistant
- https://www.home-assistant.io/blog/2026/11/04/release-202611/
- https://github.com/home-assistant/core/issues/190581
- https://github.com/home-assistant/frontend/issues/51686
- https://community.home-assistant.io/t/home-assistant-2026-11-broke-both-naming-and-automations-related-to-tp-link-tapo-cameras/1033423
- https://community.home-assistant.io/t/ha-2025-5-esphome-device-names-now-on-frontend/888042
- https://community.home-assistant.io/t/wth-can-i-not-replace-devices-with-new-ones-easily/1031248
- https://community.home-assistant.io/t/wth-replace-device-wizard/1030906
- https://community.home-assistant.io/t/wth-can-t-i-replace-an-energy-monitor-without-losing-all-its-stats-in-the-energy-dashboard/1030894
- https://github.com/OpenHomeFoundation/roadmap/issues/85
- https://github.com/home-assistant/architecture/discussions/1088
- https://github.com/home-assistant/core/issues/106159
- https://community.home-assistant.io/t/wth-cant-home-assistant-represent-the-actual-things-in-my-home-separately-from-the-devices-that-make-them-smart/1033199
- https://www.xda-developers.com/stopped-renaming-devices-home-assistant-after-automations-silently-broke/

**Exact Totem requirement**

- **Product.** Renaming or moving anything never breaks a route, grant, flow, view or chart. Replacing hardware is a guided swap with a preview. No hardware identifier ever appears in a name a person sees.
- **UX.** Rename shows an impact preview ("referenced by 3 flows, 2 views, 1 grant; nothing will break"). Replace shows "58 of 61 schemas map automatically, 3 need a choice" and a single approval. Charts are continuous across a replacement with a "replaced on" marker.
- **Architecture.** Routes, grants and history pin to the thing id (PRIMITIVES invariant 1). One thing may have many mounts; old paths stay as aliases. `thing.renamed@1` is metadata. Hardware swap mints a new id; `thing.replaced@1 {old, new, schema_map}` is the explicit migration that re-points mounts and joins history through a `successor_of` link, and safety-critical grants are re-confirmed, never inherited silently (TOT-007). Display names are a versioned client contract, `name.parts@1`, produced by a naming adapter, never a core policy (TOT-011). A view declares which presentation schema versions it renders; the bus will not route an incompatible version to it.

---

#### P05 — The setup tax (20)

**Raw user reality and HA root cause**

- Published guides put initial setup at 10–40 hours and about 40 hours for a 400-device home; one forum user estimates 120 hours on names, labels and areas alone (*individual estimates; there is no survey*). A dashboard guide opens by assuming the reader spent 40 hours on a dashboard the family will not use.
- Organisation is manual and single-parent: a user with 59 devices and 350 entities needs five trips around the UI per device to label temperature sensors; bulk area assignment works for devices but not entities or helpers; a device cannot be in two areas (65-reply WTH: door sensors, thermostats, multi-room speakers). HA removed the integration-provided suggested-area hint in 2026.9.
- One device can spawn dozens to hundreds of entities: a scene controller filling three mobile pages, a presence sensor with more than 100, a camera integration with 339, a heat-pump change producing more than 700 irrelevant ones (*individual reports and one pull request*).
- Cloud accounts turn users into developers. Nest requires a cloud project, two enabled APIs, a consent screen, an OAuth client, a paid device-access registration and a message topic with a publisher role; a docs issue says it took "a bunch of hours". SmartThings announced that from 15 December 2026 the old integration stops and users need a paid developer plan and a 24-hour token. Tuya went the other way in 2024.2 and replaced its developer account with a QR login, which shows the cliff is avoidable.
- Installing is not discovering: network discovery fails and users hard-code addresses; integrations and apps live in two places.
- **Root cause:** the registry has one area per device, labels are copied rows, entity category is a convention each integration chooses, and each integration owns its own authentication.

**Verified primary URLs**

- https://www.revimote.com/guides/home-assistant-vs-ecosystem-platform/
- https://openclaw.ghost.io/400-devices-how-i-learned-to-manage-a-smart-home-without-losing-my-mind/
- https://community.home-assistant.io/t/wth-why-cant-i-have-an-easy-way-without-going-through-many-menus-to-expose-hide-entities-on-google-home/814173
- https://community.home-assistant.io/t/do-labels-propagate-down-the-area-device-entity-hierarchy/729021
- https://community.home-assistant.io/t/wth-i-cant-bulk-assign-areas/1030981
- https://community.home-assistant.io/t/wth-why-cant-we-assign-devices-to-multiple-areas/1031022
- https://community.home-assistant.io/t/wth-areas-dont-propagate-from-the-device-down-to-the-entities-of-the-device/1035379
- https://developers.home-assistant.io/blog/2025/08/01/suggested-area-removed-from-deviceentry/
- https://community.home-assistant.io/t/hierarchical-entity-picker-during-device-onboarding/900491
- https://github.com/home-assistant/architecture/issues/276
- https://github.com/blakeblackshear/frigate-hass-integration/issues/256
- https://github.com/home-assistant/core/pull/190696
- https://www.home-assistant.io/integrations/nest
- https://github.com/home-assistant/home-assistant.io/issues/37866
- https://community.home-assistant.io/t/google-nest-unknown-error-talking-to-cloud-pub-sub-see-logs/831434
- https://community.smartthings.com/t/changes-to-the-smartthings-integration-for-home-assistant-what-s-happening-and-what-you-need-to-do/311942
- https://www.home-assistant.io/integrations/smartthings/
- https://github.com/home-assistant/core/issues/80278
- https://community.home-assistant.io/t/i-cannot-add-sonos-one-to-ha/822213
- https://community.home-assistant.io/t/wth-are-integrations-and-addons-in-two-separate-places/807519

**Exact Totem requirement**

- **Product.** Ten minutes from power-on to a named, roomed, shared, remote-reachable home (section 4). The user approves proposals; they never type an identifier.
- **UX.** A capability sheet per thing ("power, energy, signal, 14 diagnostics hidden") instead of a list. A room board the agent pre-fills. A registry listing that says before install whether an adapter discovers automatically, needs an address or needs a paid vendor plan.
- **Architecture.** Every schema declares a tier (`primary`, `diagnostic`, `config`) and a retention class; clients and agents see primary only by default (TOT-004). Mounts are many-to-many, so a door sensor sits in two rooms. Labels are saved queries, not copied rows. Adapters emit `thing.announced@1` with suggested mounts; the agent batches them into one `ask` approval (TOT-012). Cloud sign-in goes through a brokered OAuth flow; the adapter only ever holds an opaque secret handle (TOT-022, PRIMITIVES decision 6).

---

#### P06 — Dashboards are hand-built documents (20)

**Raw user reality and HA root cause**

- The default overview is a list of every entity by area: a 2024 WTH calls it practically unusable in larger installations. HA's own 2025.4 notes say it quickly becomes limited; the 2026.11 notes still describe a section as a list of cards assembled by hand, where adding a light means remembering to add its card.
- HA rebuilt the model four times in two years (sections, areas dashboard, home dashboard, automatic sections) without removing the curation step.
- Fixing it means the custom-card stack: community card sets, a CSS injection card and a browser-control card are load-bearing for many households (one popular card set has roughly 5,300 stars). A user arranging a date, weather and a slider across tablet and desktop reports being close to giving up (*anecdote*).
- On phones it is slow: a 2024 frontend issue reports 15–20 seconds for a button press to register on recent iPhones (maintainers attributed it to the browser engine); a 2026 comment reports about 20 seconds to finish rendering on a high-end phone (*anecdotes*). One author bought radio-frequency remote buttons because his wife refuses to look at the dashboard.
- Dashboards do not adapt: a tab icon that turns red when a door is unlocked needs a template sensor plus two community cards, and does not work in the native app. Per-surface defaults regressed to per-user (dated 2025.12 by one forum source; the complaint thread is WTH 2026), and the suggested workaround is one user account per wall tablet, which breaks presence.
- **Root cause:** a dashboard is a stored document of cards, not a query over the home. The client renders the whole house, evaluates templates and runs every custom card's script, so cost grows with house size.

**Verified primary URLs**

- https://community.home-assistant.io/t/dashboards-wtf/968644
- https://github.com/home-assistant/frontend/issues/20728
- https://community.home-assistant.io/t/lovelace-dashboard-slow-to-load-on-mobile-but-fast-on-computer/581929
- https://community.home-assistant.io/t/overview-dashboard-extremely-slow-on-mobile-app-browser/720989
- https://community.home-assistant.io/t/wth-overview-dashboard-needs-to-be-able-to-roll-up-areas/818122
- https://community.home-assistant.io/t/wth-dashboards/809049
- https://www.home-assistant.io/blog/2025/04/02/release-20254/
- https://www.home-assistant.io/blog/2025/09/03/release-20259/
- https://www.home-assistant.io/blog/2025/10/01/release-202510/
- https://www.home-assistant.io/blog/2026/02/04/release-20262/
- https://www.home-assistant.io/blog/2026/11/04/release-202611/
- https://automatemyhome.net/blog/smart-home-dashboard-guide/
- https://smarthomesensei.com/articles/home-assistant-dashboard-setup-guide/
- https://community.home-assistant.io/t/wth-cant-i-set-a-default-dashboard-per-device/1033505
- https://community.home-assistant.io/t/why-cant-we-specify-dashboard-type-mobile-tablet-desktop-custom/804765
- https://community.home-assistant.io/t/dashboard-arrangement/865719
- https://community.home-assistant.io/t/wth-cant-dashboard-view-icons-change-with-entity-states-or-show-notification-badges/1031474
- https://community.home-assistant.io/t/wth-why-is-there-no-hide-entity-or-hide-card/1037444
- https://community.home-assistant.io/t/wth-dashboard-suggestions-based-on-the-room/804899
- https://community.home-assistant.io/t/wth-cant-we-have-better-dashboard-navigation-options-especially-on-mobile/1031956
- https://github.com/piitaya/lovelace-mushroom
- https://github.com/thomasloven/lovelace-card-mod

**Exact Totem requirement**

- **Product.** A usable, good-looking home screen exists the moment rooms are approved. A new light appears by itself. Phone, tablet, wall panel and watch show the same home differently without duplicated layouts.
- **UX.** Rooms with live status pills, a "now" strip ranked by alerts, who is home, time of day and recent use; "show everything" is a drill-down, never the landing page. Users edit intent ("show energy when it spikes"), not layout files.
- **Architecture.** A view is `view.spec@1`, a standing query with ranking rules; a view adapter composes `view.model@1` per client and pushes deltas on a `latest` route, so render cost follows what the person sees (TOT-009). Clients declare surface capabilities and the presentation schema versions they render. Third-party renderers are sandboxed and receive a scoped view model; a failing renderer degrades to a plain tile. No template is evaluated on the client.

---

#### P07 — Notifications address devices, not people (20)

**Raw user reality and HA root cause**

- The 2026 WTH "notifying people is hard" has 463 votes. The opening story: a partner's phone was reinstalled, a new device entry appeared, and the owner had to repoint every notification.
- iOS #5790 (open): the notify action reports success, the automation trace completes, and no push arrives, through reinstall and restore.
- The companion documentation caps each app target at 500 notifications a day, resetting at midnight UTC; households with cameras can reach it. Clearing a notification is broken on iOS (#4304, open), and delivery is reported flaky off the home network.
- **Root cause:** the addressable unit is a per-registration notify target that changes on reinstall, with fire-and-forget delivery and no person, intent, acknowledgement, escalation or quiet hours.

**Verified primary URLs**

- https://community.home-assistant.io/t/wth-notifying-people-is-hard/1030879
- https://github.com/home-assistant/iOS/issues/5790
- https://github.com/home-assistant/iOS/issues/4304
- https://companion.home-assistant.io/docs/troubleshooting/faqs/
- https://contributors.home-assistant.io/companion/mobile-app-api/notifications/
- https://community.home-assistant.io/t/ios-notifications-are-flaky-while-off-network/695356

**Exact Totem requirement**

- **Product.** You notify a person or "whoever is home". A leak, door or alarm message that cannot be delivered escalates to the next person and is shown as undelivered.
- **UX.** Per-person quiet hours and urgency levels. A household feed line such as "could not reach Sam's phone 20 minutes ago; told Ada instead".
- **Architecture.** `notify.request@1 {to: person path | selector, urgency, body, actions[]}`; a notify adapter resolves surfaces using fused presence and emits `notify.delivery@1 {state: sent|delivered|acked|failed, surface}` (TOT-015). Urgent classes use reliable routes with acknowledgement deadlines and escalation; informational classes use `latest`. Rate limits live on the emitting flow's grant, so a broken flow is throttled without capping safety messages.

---

#### P08 — The hub is a single point of failure (20)

**Raw user reality and HA root cause**

- "What happens if I die?" (44 posts, October 2026): the author powered the hub off and the voice assistant lost every device, because they were exposed through HA. A reply: there is no documented plan for a non-technical occupant.
- The 2026 WTH on restarts has 228 votes; the most-liked reply says it is how HA is built and changing it is a massive job. The 337-vote WTH notes that state timestamps still do not survive a restart.
- Updates fail: core #188626 (open, 24 comments) on a mainstream single-board computer; one user describes days of thrashing and a failed clean reinstall (*anecdote*). An October 2026 report left 115 automations unavailable after a startup stage exceeded its 300-second limit (*anecdote, topic 26*).
- Actions fail quietly when a target is briefly unavailable; the requested "retry until available" exists only as a hand-built loop. Users build their own hardware watchdogs.
- **Root cause:** one process owns protocols, state, automations and UI; a blocking call stalls everything; integration code loads once at startup; and there is no contract for what still works when the server is gone.

**Verified primary URLs**

- https://community.home-assistant.io/t/what-happens-if-i-die/1028411
- https://community.home-assistant.io/t/wth-do-we-still-need-to-restart-ha-that-often/1031065
- https://community.home-assistant.io/t/wth-why-last-changed-still-doesn-t-survive-restart/1031117
- https://github.com/home-assistant/core/issues/188626
- https://community.home-assistant.io/t/wth-actions-should-wait-until-the-device-is-available/1031224
- https://community.home-assistant.io/t/wth-community-homeassistant-io-being-abused-as-a-proxy-for-being-connected-to-the-internet/1033190
- https://contributors.home-assistant.io/architecture/core/startup/
- https://contributors.home-assistant.io/core/internals/blocking-operations/
- https://community.home-assistant.io/t/home-assistant-core-2026-10-0-2026-10-2-severe-bootstrap-timeouts-115-automations-unavailable-integrations-failing-possible-automatic-rollback-to-2026-9-4/1029277

**Exact Totem requirement**

- **Product.** Updating or crashing one adapter never darkens the house. Every home has a one-page "house without the brain" sheet generated from its own things.
- **UX.** A health badge: "if Totem is off, 11 of 14 things still work by hand; 3 need attention". Updates are proposals with a rollback button. No "restart to apply".
- **Architecture.** Adapters are supervised, isolated and restarted with backoff; the API listens before adapters are ready and reports readiness per adapter (TOT-003). Adapters declare `fallback@1 {mode: manual-control | local-binding | cloud-only | none}` per thing, and radio adapters can install local bindings as failsafes (TOT-025). Reliable routes retry until the target is available and dead-letter with an event when the deadline passes (TOT-002).

---

#### P09 — The monthly breaking-change train (20)

**Raw user reality and HA root cause**

- *Aggregate (topic 26):* 243 documented backward-incompatible changes across the 23 releases from 2025.1 to 2026.11; 100 in 2025 and 143 in 2026; a single release ranges from 1 to 45. One track estimated 5–15 per release from a sample; the counted figures supersede that estimate.
- Changes are per-integration renames and inversions users must diff against their own automations: tilt semantics inverted, state strings re-spelled, re-authentication forced, integrations removed.
- 2026.2 renamed add-ons to apps and moved developer tools out of the sidebar (pushback posts with 92 and 57 likes). 2026.11 changed naming (P04) and absorbed HACS in the same release. A 2026 WTH says backups and naming were released "to the Community's surprise — even shock".
- The request for a long-term-stable channel was closed as a duplicate of "48 releases a year: a plea for update profiles". The update check itself gives no progress or last-checked time.
- **Root cause:** one release train for core and every integration; names, IDs and rendering are coupled; no compatibility channel and no way to preview what an update changes for this household.

**Verified primary URLs**

- https://www.home-assistant.io/blog/categories/release-notes/
- https://contributors.home-assistant.io/releases/how-it-works/
- https://www.home-assistant.io/blog/2025/11/05/release-202511/
- https://www.home-assistant.io/blog/2026/10/07/release-202610/
- https://www.home-assistant.io/blog/2026/11/04/release-202611/
- https://community.home-assistant.io/t/2026-2-home-sweet-overview/982992/
- https://community.home-assistant.io/t/wth-48-releases-a-year-a-plea-for-update-profiles/1031101
- https://community.home-assistant.io/t/wth-does-ha-not-have-a-long-term-stable-release/1031323
- https://community.home-assistant.io/t/wth-is-ha-community-not-better-involved-in-forward-plans-before-too-late/1035824
- https://community.home-assistant.io/t/wth-improve-feedback-when-checking-for-updates/1032513

**Exact Totem requirement**

- **Product.** "Will my house still work?" is answered before the update, per adapter, for this household. A stable channel exists from the first release.
- **UX.** An update card reads "Zigbee adapter 1.4 → 1.5: 0 flows change behaviour, 2 labels change, no new permissions. Apply / Later / Details", with one-tap rollback.
- **Architecture.** A schema major never mutates; a breaking change is a new major with a translation adapter (PRIMITIVES decision 5). Each adapter has its own release channel. A preflight replays recorded events through the candidate version in dry-run and diffs the emitted events (TOT-017). The capability-diff gate from RULES.md flags any widened grant. Every release ships a machine-readable compatibility report.

---

#### P10 — "Why did that happen?" has no answer (20)

**Raw user reality and HA root cause**

- HA keeps the last five traces per automation. A five-minute time pattern overwrites all five in 25 minutes. Raising the number is per-automation YAML; a global setting was requested in 2024 (19 votes) and again in 2026 (27 votes).
- Traces are per automation: a chain through scripts means opening each one. When one automation triggers another, the second trace says it was triggered manually.
- 2026.9 added a "why it changed" chain to the activity view, the best debugging improvement in years. The same notes admit an earlier redesign had removed the sentence that said where an entry came from. The chain still ends at HA's boundary: a 2026 thread on activities with no apparent cause ended at two overlapping Zigbee groups, with the UI reporting that no cause was recorded.
- Template errors are logged without origin (91 votes): no automation, card or browser is named.
- The 54-vote WTH on trace readability compares it to reading a verbose language and notes it is still not colour-blind friendly.
- **Root cause:** causality is a ring buffer inside each automation, not a property of events; sources outside HA's automation engine carry no context.

**Verified primary URLs**

- https://www.home-assistant.io/docs/automation/testing/
- https://www.home-assistant.io/docs/automation/troubleshooting/
- https://community.home-assistant.io/t/wth-are-automation-traces-so-difficult-to-read/1035530
- https://community.home-assistant.io/t/wth-can-t-we-change-the-number-of-traces-for-all-automations-in-one-spot/803584
- https://community.home-assistant.io/t/wth-isn-t-it-possible-to-set-the-number-of-traces-of-an-automation-via-the-gui/1032404
- https://community.home-assistant.io/t/wth-automation-trace-timeline-actions-triggering-automations-considered-manual-triggers/1032805
- https://community.home-assistant.io/t/wth-why-do-some-activities-have-no-apparent-cause/1035121
- https://community.home-assistant.io/t/wth-cant-i-tell-where-a-broken-template-came-from/1030898
- https://www.home-assistant.io/blog/2026/09/02/release-20269

**Exact Totem requirement**

- **Product.** Any change in the house can be explained in one tap by anyone allowed to see it, in plain language, including changes caused by a wall switch, a radio group or a cloud app.
- **UX.** A timeline: "Hallway light on 02:14 ← flow 'Night path' rev 3 ← motion in hallway (Zigbee adapter, good quality) ← allowed by grant 'night lights'". The same answer from the CLI (`totem why <path> --at 02:14`) and from the agent.
- **Architecture.** The bus stamps `trace_id`, `caused_by`, hop count, `bus_time` and provenance on every event; emitters cannot forge them (TOT-001). A causality adapter answers `why.query.request@1` by walking stored events (TOT-020). Retention is a storage-adapter policy, so a chatty flow cannot evict the run that matters. Adapters attribute outside causes as far as the protocol allows ("caused by group `stairwell`, not by a flow").

---

#### P11 — Automations fail silently (20)

**Raw user reality and HA root cause**

- 2026 WTH threads: 71 votes for "why doesn't HA proactively tell me when something is not working", 50 for failure notification, 48 for "tell me when my home automation is broken", 22 for errors not being logged with their traces, 53 asking why a popular community diagnostics add-on is not standard.
- A typical report: the automation ran, the action failed, and nothing anywhere said so; the user noticed because the volume did not change (*anecdote*). Sensors are discovered offline days later when something does not fire.
- The do-it-yourself fix is an automation that watches the log for errors; one user reports it triggered itself and brought the server to a halt in about ten seconds (*anecdote*).
- Continue-on-error is set per action; there is no per-automation failure hook; the Repairs surface covers integration setup, not "this automation has not succeeded in three days".
- **Root cause:** an action failure is a log line, not a routable fact, and nothing tracks success per automation or per target.

**Verified primary URLs**

- https://community.home-assistant.io/t/wth-does-home-assistant-not-proactively-tell-me-when-something-is-not-working/1031061
- https://community.home-assistant.io/t/wth-can-t-i-get-notified-when-an-automation-fails/1032949
- https://community.home-assistant.io/t/wth-can-t-home-assistant-tell-me-when-my-home-automation-is-broken/1033515
- https://community.home-assistant.io/t/wth-why-arent-automation-errors-logged-with-their-traces/1032213
- https://community.home-assistant.io/t/wth-why-isnt-spook-a-standard-functionality/1033231
- https://community.home-assistant.io/t/wth-actions-should-wait-until-the-device-is-available/1031224

**Exact Totem requirement**

- **Product.** The house tells you, once and clearly, when something it is supposed to do has stopped working.
- **UX.** A weekly house-health digest and an immediate alert for safety-relevant flows: "Leak alert flow has failed 3 times since Tuesday: basement sensor silent 4 days".
- **Architecture.** A failed request produces `request.rejected` from the bus (`no_route`, `denied`, `timeout`) or `action.failed@1` from the owning adapter, both carrying the trace. Each route exposes `route.health@1 {last_success, error_rate, lag, dead_letters}`; a health adapter raises `route.degraded@1` and `thing.silent@1` (TOT-021). Flow steps declare `on_error: stop|continue|retry|compensate`. The hop count and per-trace budgets on the bus stop a failure notifier from feeding itself (PRIMITIVES invariant 2).

---

#### P12 — Ghost triggers and lost timers (20)

**Raw user reality and HA root cause**

- A reconnect or restart produces a transition from `unavailable` back to the previous state, and state triggers fire on it: a gate opened by itself after HA started; a washer-done alert fired after a plug briefly dropped to zero (*anecdotes*). The filter is YAML-only and does not exist for numeric triggers. A 2025 core issue asking for a safer default went stale; the reporter called HA "completely unreliable" two weeks in.
- Button event entities restore their last state after a restart and look like a press.
- On restart, save or reload, every running delay, wait and "for at least" duration is lost; the documentation's workaround is a timer helper plus a second automation. Saving an unrelated automation resets a pending duration trigger.
- Run modes silently drop, restart or queue runs; automations built from blueprints cannot choose a mode. A 2025 analysis of cross-automation concurrency summarises community advice as: it does what it does, use a helper as a mutex, or read the code.
- **Root cause:** availability is encoded as a state value; waiting state lives in memory inside the automation engine; concurrency is an unlabelled dropdown.

**Verified primary URLs**

- https://community.home-assistant.io/t/wth-why-is-ignoring-unknown-unavailable-states-so-difficult/809914
- https://github.com/home-assistant/core/issues/158810
- https://community.home-assistant.io/t/can-i-add-a-condition-to-an-automation-to-not-run-if-entity-was-recently-unavailable/916554
- https://community.home-assistant.io/t/gate-opens-alone-after-ha-start/896566
- https://community.home-assistant.io/t/help-with-event-entity-triggers/843200
- https://www.home-assistant.io/docs/automation/modes
- https://www.home-assistant.io/docs/automation/editor/
- https://community.home-assistant.io/t/automation-trigger-switch-on-for-10-minutes-doesnt-trigger-after-automation-reload/390732
- https://community.home-assistant.io/t/status-of-for-trigger/333591
- https://www.thecandidstartup.org/2025/10/20/home-assistant-concurrency-model.html

**Exact Totem requirement**

- **Product.** A restart, reconnect or update never causes a physical action. A 30-minute wait survives a restart.
- **UX.** Flow cards show "waiting until 21:40 (survives restart)". The editor asks one plain question when a flow can overlap itself: "if this triggers again while running: ignore, restart, queue or run alongside?"
- **Architecture.** Availability is the event's `quality` (`good | degraded | stale | unavailable | unknown`), never a payload value; adapter reconnects emit `adapter.lifecycle@1`, not a value change (TOT-001). Flows declare `requires.quality` (default `good`) and `on_degraded: skip|hold|retry` (default `skip`). A wait is a persisted `flow.resume@1` with `due_at` in the commit store, resumed with its original trace after restart (TOT-005, TOT-018). Concurrency is a declared flow property with idempotency keys so a group and its member cannot double-fire.

---

#### P13 — The Jarvis gap (20)

**Raw user reality and HA root cause**

- HA is a reactive rule engine plus a reactive chat box. It does not notice that the porch light goes off at 23:00 on weeknights, that the fridge door has been open four minutes or that a lock battery is at 8% unless someone authored each rule.
- The founder said in 2020 that proactive software that is wrong gets turned off and that the likely outcome was suggested automations. The 2025 roadmap still frames proactive suggestion as a "what if", using fridge-door and water-leak examples. A 2026 WTH repeats the wish for ready-made automations such as low-battery alerts.
- The market filled the gap with three independent community add-ons in 2026 (a habit-detection sidecar in February, a proactive butler in June, a pattern miner in November). Each rebuilt the same missing pieces: causality inference, longer history and a suggestion review screen. The pattern miner's notes say HA's 10-day recorder is too short for habits, so it keeps its own 120-day store, and that it must infer who caused each change. It reports 4,760 recorded events of which 263 looked manual (*one project's figure; the track report gives the window inconsistently as twelve days and as day one*).
- **Root cause:** no causality on events, no proposal primitive, no trust ladder and no long-enough history by default.

**Verified primary URLs**

- https://community.home-assistant.io/t/wth-why-ha-doesnt-predict-my-wishes/220481
- https://www.home-assistant.io/blog/2025/05/09/roadmap-2025h1/
- https://community.home-assistant.io/t/wth-integrations-dont-come-with-suggested-dashboard-cards/1035064
- https://community.home-assistant.io/t/jarvis-aio/1027117
- https://github.com/sam3gp8/jarvis-aio
- https://github.com/Igypop78/pattern-pilot
- https://tinkermyhome.com/en/projects/pattern-pilot/
- https://hackaday.com/2026/02/08/habit-detection-for-home-assistant/
- https://github.com/OpenHomeFoundation/roadmap/issues/159
- https://github.com/OpenHomeFoundation/roadmap/issues/157

**Exact Totem requirement**

- **Product.** In the first ten minutes the agent proposes two or three useful flows from what it found, with a preview. After a few weeks it proposes habits it observed, with evidence. It never acts on a new idea without being told it may.
- **UX.** A proposal card: what, why, the evidence ("would have run on 9 of 9 workdays, 0 misfires"), a preview labelled *simulated* or *from your history*, and four buttons: accept, edit, not now, never.
- **Architecture.** A patterns adapter reads stored events, mines only `human`-provenance actions (so it never learns from its own flows) and emits `suggestion.proposed@1` (TOT-029). The trust ladder is grant state per flow: `shadow` (logged intents only) → `ask` → `allow`, widened only by a human and revocable. Anomalies are `anomaly.detected@1` with severity and evidence. Habit mining needs a longer storage profile; the UI states the retention trade (section 3.3, tension 2).

---

#### P14 — Community code breaks on every core bump (20)

**Raw user reality and HA root cause**

- One issue after 2025.7.3 lists six community integrations dead at once. The store integration itself has failed to set up after core updates (2025.1, 2025.6, 2025.12), taking custom dashboard cards with it.
- All integrations install their Python requirements into one environment. A community integration's upper pin on a file-I/O library fought the version core ships, and the import failed intermittently on both store updates and container recreation; the post-mortem quotes a comment in core's constraints file saying the library keeps getting downgraded by custom components. The same pattern recurs with a Modbus library (2025 and again 2026.7) and an MQTT client (2022 and 2025).
- Runtime jumps: 2025.2 required Python 3.13 and a private standard-library symbol's removal killed an abandoned integration used by a household with 80 devices; 2026.3 moved to Python 3.14 and custom-integration requirements stopped installing, with manual fixes erased by a rebuild.
- HA's FAQ says almost all dependency problems come from custom integrations; the remedies offered are restart, update or restore a backup.
- *Aggregate (topic 26):* 7,489 custom integration domains are reported and 23.3% of installations sharing integration data report HACS.
- **Root cause:** one interpreter, one package set, exact pins in core, no isolation.

**Verified primary URLs**

- https://github.com/home-assistant/core/issues/149288
- https://github.com/alandtse/alexa_media_player/issues/3617
- https://github.com/home-assistant/core/issues/178314
- https://github.com/home-assistant/core/issues/166255
- https://github.com/blakeblackshear/frigate-hass-integration/issues/1082
- https://github.com/home-assistant/core/issues/132428
- https://www.home-assistant.io/faq/problems-with-dependencies/
- https://community.home-assistant.io/t/managing-pymodbus-versions-in-custom-integrations/823773
- https://github.com/tomwellnitz/Webasto-Next-Modbus/pull/89
- https://community.home-assistant.io/t/shelly-for-hass-stopped-working-after-upgrade-to-2022-3-problem-with-paho-mqtt/398448
- https://github.com/hacs/integration/issues/4325
- https://github.com/hacs/integration/issues/4924
- https://community.home-assistant.io/t/hacs-fails-to-load-since-upgrade/907099
- https://community.home-assistant.io/t/frontend-dashboard-not-visible-anymore-in-companion-app/822580
- https://github.com/signalkraft/mypyllant-component/issues/320
- https://contributors.home-assistant.io/core/integrations/manifest/
- https://www.home-assistant.io/blog/2026/03/04/release-20263/
- https://github.com/home-assistant/core/pull/153939
- https://analytics.home-assistant.io/custom_integrations.json

**Exact Totem requirement**

- **Product.** Updating Totem never breaks an adapter you did not update. An adapter that cannot start says so and everything else keeps running.
- **UX.** "Camera adapter could not start: needs runtime X, which this build no longer provides. Roll back / Find an update." No traceback.
- **Architecture.** Each adapter is a signed artifact with its own dependency closure and declared runtime (WASM component or confined process); nothing resolves a global package set (TOT-003). The supervisor keeps the previous version installed and swaps back on a failed health gate. A failed install emits `adapter.lifecycle@1 {state: install_failed, reason}` and touches nothing else. The registry refuses to offer an artifact whose declared bus and schema requirements this install cannot meet.

---

#### P15 — The only door for new hardware support is unsandboxed, unsigned and discovery-less (20)

**Raw user reality and HA root cause**

- The Marketplace documentation says its content runs in Home Assistant, can access the home, the data and the host, and is not tested, audited or supported. The pull request that added it states there are no signatures or checksums on what is installed and that installed cards run in every user's browser.
- It has failed before: a 2021 disclosure covered a directory-traversal flaw in the community store's file serving plus five other custom integrations, one never fixed (now tracked with a high-severity CVE).
- Users see the gap: a 2026 WTH asks for per-integration visibility of external connections; a reply to the launch thread says the warning "makes no sense" because documentation cannot protect against a malicious or compromised integration.
- From 2026-12-01 this is where all new integrations go, and the announcement concedes they do not get discovery and that test and quality tools are still wanted. The listing shows downloads, stars and last change: popularity and staleness, not conformance.
- *Aggregate, with a caveat:* the Marketplace integration shows on 58.1% of active installations, but it is set up by default, so that is presence, not opt-in adoption; the opt-in signal is the 23.3% that reported HACS.
- A custom integration with the same domain as a built-in silently replaces it (L06).
- **Root cause:** extensions are code imported into the server process with ambient authority; there is no manifest of capabilities to enforce, sign or diff.

**Verified primary URLs**

- https://www.home-assistant.io/integrations/marketplace/
- https://github.com/home-assistant/core/pull/183502
- https://contributors.home-assistant.io/blog/2026/12/01/new-integrations-go-to-the-marketplace/
- https://contributors.home-assistant.io/marketplace/how-it-works/
- https://contributors.home-assistant.io/marketplace/guides/integrations/
- https://www.hacs.xyz/docs/marketplace/
- https://www.home-assistant.io/blog/2021/01/22/security-disclosure/
- https://app.opencve.io/cve/?vendor=home-assistant
- https://community.home-assistant.io/t/wth-market-place-security-show-new-external-connections/1032800
- https://community.home-assistant.io/t/open-the-marketplace-and-read-the-warning-first-installing-and-updating-work-once-it-is-accepted-appears-when-updating-hacs/1027176
- https://community.home-assistant.io/t/wth-does-every-integration-get-the-keys-to-my-whole-house/1033549
- https://www.xda-developers.com/home-assistant-is-no-longer-accepting-new-integrations-as-it-opens-up-the-marketplace-for-them/

**Exact Totem requirement**

- **Product.** Installing a community adapter is as safe as installing a phone app: you see what it can reach, it cannot exceed that, and an update that asks for more is flagged.
- **UX.** A permission summary in plain language ("talks to api.vendor.example; uses the Zigbee radio; cannot see cameras or locks"). Badges are facts: signed, conformance run passed on a date, observed error rate.
- **Architecture.** A manifest declares bus grants and sandbox capabilities (egress hosts, radios, USB, mDNS, storage); the supervisor enforces them at the process or WASM boundary, and children get at most a subset (RULES rule 7). Secrets are opaque handles injected at the egress boundary (PRIMITIVES decision 6). Artifacts are signed; the capability-diff gate blocks silent widening. Discovery is a public schema any adapter can subscribe to, so registry adapters get the same first-run treatment as in-box ones (TOT-014, TOT-027).

---

#### P16 — Backups and history are one fragile monolith (20)

**Raw user reality and HA root cause**

- 2025.1 made backups encrypted by default with a generated key. Users restoring later were asked for a password they never chose; the forum's answer was that without the saved key the backup is lost. Archives could not be inspected or partially extracted. Users report about 20 attempts to get one working backup, and three successes in 30–40 tries (*anecdotes*). 2025.2 made encryption optional except for cloud.
- Restores: over five hours for 4 GB on a desktop-class machine; a 2.2 GB restore that looked stuck for six hours until the page was refreshed, although the page says not to refresh (*anecdotes*). A 2026 poster guesses from CPU and disk activity whether the restore is alive.
- One write-up: a 25 GB database, about 100 GB of archives and 1 hour 45 minutes per backup with encryption (*anecdote*). The vendor's cloud plan includes 5 GB for the latest backup only.
- The recorder is the default memory: *aggregate (topic 26)* 95.8% of reporting installs use SQLite; it commits every five seconds and its documentation warns about SD-card wear and needing free space equal to the database for a rebuild. The 2024.7–2024.8 migration produced multi-day I/O storms; one report measured a database growing from about 50 GB to 69.9 GB and roughly 5.7 TB read (*anecdote*). A five-second power cut bricked an SD card (*anecdote*).
- **Root cause:** one tarball of everything, one database written on every state change, no verification step, no progress model, and key custody that happened silently.

**Verified primary URLs**

- https://www.home-assistant.io/blog/2025/01/03/release-20251/
- https://community.home-assistant.io/t/2025-1-backing-up-into-2025/821339
- https://community.home-assistant.io/t/decryption-tool-for-backups-and-option-to-not-encrypt-backups/821719
- https://community.home-assistant.io/t/backup-password/838381
- https://community.home-assistant.io/t/new-backups-dont-work-since-they-changed-with-2025-1-1/827550
- https://community.home-assistant.io/t/automatic-backups-having-problems/830253
- https://community.home-assistant.io/t/wth-does-restoring-a-full-backup-take-soooooooooo-long/805332
- https://community.home-assistant.io/t/wth-is-there-no-progress-indication-when-restoring-a-backup/802454
- https://github.com/home-assistant/core/issues/138511
- https://pub.jamesog.net/3lysnfelse22w
- https://www.nabucasa.com/news/2026-01-06-product-update/
- https://www.home-assistant.io/integrations/recorder/
- https://www.home-assistant.io/more-info/free-space/
- https://community.home-assistant.io/t/sqlite-db-issues-heavy-disk-i-o-since-upgrade-to-2024-8-1/758917
- https://community.home-assistant.io/t/psa-2024-7-recorder-problems/746428
- https://community.home-assistant.io/t/sqlite-database-reconstruction-recorder-purge-not-working/757164
- https://community.home-assistant.io/t/bricked-sd-card-after-power-outage/865627
- https://edvoncken.net/2025/01/reduce-homeassistant-database/
- https://community.home-assistant.io/t/running-with-very-large-databases/953475

**Exact Totem requirement**

- **Product.** The part of a home that is hard to recreate (things, mounts, grants, flows, radio maps, secrets) restores in minutes, and you know a backup works before you need it. Losing history never means losing the home.
- **UX.** A recovery kit ceremony once: save or print, then confirm by re-entering part of it. Restore shows "step 3 of 7, 61%" and can be resumed. Each thing shows "keeping this costs about 40 MB a day".
- **Architecture.** Two artifacts, both from adapters: a small **configuration export** (mounts, grants, flow revisions, schema registry, radio network maps, sealed secrets) and optional **history segments** from the storage adapter. Each export carries a manifest of content hashes and is verified by a trial restore into a throwaway bus (TOT-024). Storage has a write budget per schema; ephemeral and diagnostic schemas are never written (TOT-004, TOT-005). If storage fails the bus keeps routing and announces "history is off".

---

#### P17 — Radios eat weekends (20)

**Raw user reality and HA root cause**

- **Zigbee.** The bridge software's own documentation warns that changing the network identifiers resets the network and every device must be re-paired. One user lost about 120 devices, re-paired them, and six weeks later reported nearly 140 pairings in a day and about 4,000 over 22 months (*one user's count*). A coordinator firmware update took a mesh down; one user power-cycles the coordinator every 14–21 days. Restoring HA and the bridge add-on brought back a database containing only the coordinator.
- **Z-Wave.** The mesh lives on the stick, the metadata in HA. Migrating between controller generations failed with unsupported-format and size-mismatch errors; a firmware update bricked the old stick (*anecdote*); the vendor tool workaround carries a brick warning; a "skip compatibility check" toggle does the opposite of what users expect. After one migration nodes were alive with no control entities.
- **Thread and Matter.** "This device needs a Thread border router" is fixed by syncing network credentials to the phone, which the error never suggests. A transport-level option had to be disabled by hand for commissioning to work, and the fix did not survive a restart. HA's Matter documentation says it depends on IPv6 and multicast flowing freely and may not suit segmented networks; a 48-post WTH covers VLANs and multiple interfaces. Voice speakers form their own Thread networks.
- **Root cause:** thing identity, radio identity and the network map are entangled and stored in different places; commissioning is a black box that surfaces protocol error strings.

**Verified primary URLs**

- https://www.zigbee2mqtt.io/guide/installation/20_zigbee2mqtt-fails-to-start_crashes-runtime.html
- https://community.home-assistant.io/t/broken-zigbee2mqtt-need-help-understanding-the-log/823507
- https://community.home-assistant.io/t/catastrophic-zigbee2mqtt-failure/924788
- https://community.home-assistant.io/t/complete-zigbee2mqtt-failure/941702
- https://community.home-assistant.io/t/todays-slzb-06-firmware-update-killed-zigbee2mqtt-help/867044
- https://github.com/Koenkk/zigbee2mqtt/issues/23869
- https://community.home-assistant.io/t/zigbee2mqtt-no-devices-after-restore/918293
- https://community.home-assistant.io/t/aeotec-gen-5-z-stick-migration-to-800-series-controller-help/796253
- https://community.home-assistant.io/t/zooz-800-to-zwa-2-migration/949117
- https://community.home-assistant.io/t/cannot-restore-nvm-backup-from-uzb-fw5-37-sdk-6-81-1/927083
- https://community.home-assistant.io/t/z-wave-devices-alive-after-stick-migration-but-no-control-entities-created/948020
- https://github.com/zwave-js/backlog/issues/102
- https://github.com/home-assistant/core/pull/144413
- https://www.home-assistant.io/integrations/zwave_js/
- https://community.home-assistant.io/t/zwave-failed-backup-restore/920468
- https://community.home-assistant.io/t/thread-border-router-required-error-when-setting-up-matter-device-on-ios-app/765161
- https://github.com/home-assistant/addons/issues/4265
- https://www.home-assistant.io/integrations/matter/
- https://community.home-assistant.io/t/struggling-with-matter-over-thread-unstable-otbr-setup-and-connectivity-issues/939127
- https://community.home-assistant.io/t/all-things-matter/1029028
- https://community.home-assistant.io/t/unable-to-add-additional-aqara-p2-sensors-matter-thread/906310
- https://community.home-assistant.io/t/wth-ha-doesnt-gracefully-handle-vlans-or-multiple-network-interfaces/1031317

**Exact Totem requirement**

- **Product.** A dead coordinator or stick is a guided swap, not a rebuild. Radio problems are shown as a picture of the mesh with the broken hop in red, not as a log line. Honest limit: Totem cannot repair protocol or vendor firmware faults; it can stop them destroying names, rooms, flows and history.
- **UX.** "83 of 120 restored; 37 need a button press; here is the order, nearest first." Commissioning errors are sentences with an action: "your phone does not have this network's credentials: send them".
- **Architecture.** The radio adapter owns a replaceable, versioned map `radio address → thing id`, exported with the configuration backup and validated before the radio is touched (TOT-023). Commissioning is a state machine exposed as events (`commission.state@1`). Border routers and bridges are stacked adapters with health per hop. Radio firmware updates are staged with automatic rollback. A network preflight flow tests multicast and IPv6 before the user commissions anything.

---

#### P18 — An LLM with ambient authority (20)

**Raw user reality and HA root cause**

- **Confident lies and wrong targets.** Users report the assistant saying a light is on while it stays off (a model without tool calling), picking the wrong one of two similarly named lights, and one developer estimates the wrong target about 20% of the time (*anecdotes*). A small model reported success after an invalid-slot error.
- **Context flood.** New entities are exposed to the assistant by default; a 2024 WTH author with over 6,000 entities found 69 network switch ports exposed to voice. A measuring tool shows a 207-entity sample house producing a 4,840-token system prompt, 59.1% of an 8,192-token window (*one tool's sample*). HA's documentation recommends fewer than 25 exposed entities for local models. 2026.11 added bulk expose and unexpose; the model is still one global flag per entity.
- **No gate.** HA documents two tool sets; the wider one reaches every entity and, in the documentation's words, does not ask before it acts. Voice satellites are not signed in, so the system cannot tell who is speaking.
- **Injection is demonstrated.** Published research documents 14 attack scenarios against a production assistant through calendar invitations, email and shared documents, including control of home automation, with 73% rated high or critical. A popular third-party bridge to AI clients treats authenticated clients as trusted and leaves injection defence to the client. About 4.1% of active installations report the OpenAI integration (*aggregate*).
- **Root cause:** exposure is a global boolean, the tool surface is built from it and sent whole every turn, the model holds a direct write handle, and events carry no provenance.

**Verified primary URLs**

- https://www.home-assistant.io/integrations/llm/
- https://www.home-assistant.io/voice_control/best_practices
- https://www.home-assistant.io/integrations/ollama/
- https://www.home-assistant.io/integrations/openai_conversation/
- https://community.home-assistant.io/t/wth-are-all-new-entities-exposed-to-assist-by-default/803889
- https://github.com/LeeGyeongPil/assist-budget
- https://community.home-assistant.io/t/how-to-get-local-llm-working-correctly-with-assist/983018
- https://community.home-assistant.io/t/ai-voice-control-for-home-assistant-fully-local/715955
- https://community.home-assistant.io/t/using-llama-3-to-control-home-assistant/743937
- https://github.com/home-assistant/core/issues/138889
- https://www.safebreach.com/blog/invitation-is-all-you-need-hacking-gemini/
- https://arxiv.org/html/2508.12175
- https://www.bleepingcomputer.com/news/security/google-calendar-invites-let-researchers-hijack-gemini-to-leak-user-data/
- https://github.com/homeassistant-ai/ha-mcp/security
- https://publicasta.com/smart_home/home_assistant_2026_10_mcp_security_checklist?lang=en

**Exact Totem requirement**

- **Product.** An agent can only see and touch what it was granted, says truthfully what happened, and cannot be talked into unlocking a door by a calendar title.
- **UX.** "Show me what you would turn off" lists targets without acting. Consequential actions ask on a trusted client. A privacy line per agent: "sends 14 names and today's calendar to one host; 1,204 calls in 30 days".
- **Architecture.** An agent is a principal with path and schema grants, an egress allowlist and a rate limit; a new thing has no grant until one is issued, so auto-exposure cannot be represented. Context is assembled per request from granted, primary-tier, non-ephemeral schemas under a token budget; overflow fails closed with `context.over_budget@1`. The model emits `action.proposed@1`; policy turns it into a request (allow), an approval (ask) or a rejection (deny) (TOT-012). The reply is generated from the confirmation event, not from the model's belief. The bus refuses safety-critical requests whose causal chain includes `external_untrusted` input (PRIMITIVES invariant 9).

---

#### P19 — Voice fails the family at the front end (16)

**Raw user reality and HA root cause**

- **Wake word.** A 19-post thread runs from launch to late 2025: works only within a metre, needs shouting, "a £60 paperweight". One commenter reports about 95% recognition for an adult male and about 30% for the women and children at home; a 2026 WTH says a partner must lower her voice (*anecdotes; no project-level accuracy data exists*). A community analysis attributes it to training on synthetic samples with little variation.
- **Arbitration.** A maintainer confirms the first satellite to start a pipeline wins and a second is denied; a loudness-based proposal was closed as stale in August 2026. A user with seven satellites reports two to four hearing every wake word; when the wrong one wins, recognition returns no text and nothing happens.
- **Self-hearing.** The satellite re-opens its microphone when the speech stream ends rather than when playback ends, hears its own follow-up question and answers itself; users pin older firmware.
- **Latency.** On the vendor's entry hub a reviewer waited 5–10 seconds locally. Third-party benchmarks put the fastest speech-recognition models at 0.3–1 s and the largest at 6.8 s on four cores, doubling on two (*synthetic best cases*); a language-model answer adds about 4 s and a tool call about 8 s. Since 2025.10 a chime replaces the spoken confirmation for same-room actions. HA's October 2026 architecture proposal concedes the staged pipeline is hard to set up and cannot use speech-to-speech models.
- **Rigid sentences.** The built-in matcher only knows its templates; built-in intents cannot be disabled and override custom ones; the official best-practice answer is to rename and alias.
- **Root cause:** each stage is a fixed step with hard-coded policy (first wins, built-ins win, stream end means playback end) and thin events (no loudness, no quality, no deadline).

**Verified primary URLs**

- https://community.home-assistant.io/t/home-assistant-voice-preview-edition-weak-mic/814551
- https://news.ycombinator.com/item?id=47398534
- https://community.home-assistant.io/t/home-assistant-voice-pe-wake-word/814502/18
- https://community.home-assistant.io/t/wth-female-voice-has-trouble-waking-voice-pe/1032572
- https://github.com/home-assistant/core/issues/157762
- https://community.home-assistant.io/t/vpe-multiple-satellites-which-wins-on-wake-word-does-not-work-well/1019767
- https://community.home-assistant.io/t/voice-satellite-comparison-ha-voice-pe-vs-futureproofhomes-satellite1-vs-seeed-respeaker-xvf3800/1026509/2
- https://github.com/esphome/home-assistant-voice-pe/issues/537
- https://www.matteralpha.com/review/home-assistant-voice-preview-edition-review
- https://computingforgeeks.com/best-voice-assistant-home-assistant/
- https://www.hackster.io/zvikapika/hey-jarvis-meet-hermes-an-esp32-s3-voice-agent-for-home-7cbfcd
- https://www.xda-developers.com/voice-control-home-assistant-answers-faster-than-alexa-hardware-had/
- https://github.com/home-assistant/architecture/discussions/1540
- https://www.bigiron.cc/guides/assist-custom-sentences-intents-aliases-cheatsheet
- https://community.home-assistant.io/t/ability-to-turn-off-default-intents-for-assist/636954
- https://community.home-assistant.io/t/wth-is-up-with-voice-preview/1030929

**Exact Totem requirement**

- **Product.** Voice works first on the phone everyone already has, then on satellites. The nearest satellite answers. The system shows when it hears some household members worse than others. Honest limit: Totem cannot fix a microphone, an enclosure or a training set; it can make every stage replaceable and every failure visible.
- **UX.** "Your kitchen satellite hears Ada 9 times in 10 and Sam 4 in 10: try another wake model or placement." An unmatched phrase offers "teach me this".
- **Architecture.** Wake, arbitration, speech recognition, intent, language model and speech output are adapters. `wake.detected@1` carries confidence, level and signal-to-noise; an arbitration adapter holds a short window and picks by declared policy, re-dispatching to the runner-up on empty recognition. Output adapters emit `playback.completed@1` after the buffer drains, and microphone re-arming waits for it. The pipeline is a flow with `deadline_ms`: a selector-based fast path and the model run in parallel and the first valid result commits. Conversations and timers are things on the bus, not firmware state (TOT-030).

---

#### P20 — Authoring is unsafe and untestable (16)

**Raw user reality and HA root cause**

- **Lost work.** The 2024 WTH on comments disappearing from YAML has 403 votes: saving in the UI re-serialises the whole automations file, dropping comments and reformatting everything. Automations in split or package files are readable but not editable in the UI; a 2025 issue shows a UI edit writing a duplicate that silently overrides the packaged one. The 2026 request for version history has 132 votes.
- **No rehearsal.** 91 votes for mocking an automation, 45 for testing a trigger, plus a request for breakpoints and stepping. "Run actions" skips trigger context. Users avoid testing climate and lock automations because a wrong run has physical consequences and test by flipping states by hand, sometimes forgetting to flip them back.
- **Templates.** States are strings by design; the 64-vote WTH opens with three power readings being concatenated into `5.0126.66666412353543.3333320617676` instead of summed. Number conversion on an unknown value raises and silently turns the sensor unknown; one division by zero at startup broke a template sensor until it was edited.
- **Reuse.** Blueprints are one-way once customised and cannot hold per-instance state (L08).
- **Root cause:** an automation is a file with two owners, expressions are untyped text, and the engine has no notion of an intent separate from its effect.

**Verified primary URLs**

- https://community.home-assistant.io/t/wth-comments-disappear-from-yaml-editor/802437
- https://community.home-assistant.io/t/wth-why-isn-t-there-a-flow-editor-for-automations/802484
- https://community.home-assistant.io/t/wth-don-t-automations-and-scripts-have-version-history/1032339
- https://community.home-assistant.io/t/make-scripts-automations-editable-from-ui-independent-of-yaml-file/410800
- https://github.com/home-assistant/core/issues/155519
- https://www.home-assistant.io/docs/automation/yaml/
- https://community.home-assistant.io/t/do-you-utilise-github-to-track-changes-in-your-configuration-if-you-use-the-ha-ui-to-create-automations/747061
- https://community.home-assistant.io/t/wth-please-continue-yaml-support/1035166
- https://community.home-assistant.io/t/is-there-a-way-to-combine-ui-editing-with-split-automation-yaml-files/1027274
- https://community.home-assistant.io/t/wth-can-t-we-still-mock-our-automation/1031122
- https://community.home-assistant.io/t/wth-why-can-t-i-test-an-automation-trigger/1031275
- https://community.home-assistant.io/t/wth-automations-and-scripts-need-a-real-debug-mode-breakpoints-stepping-variable-inspection/1036506
- https://community.home-assistant.io/t/wth-are-templates-so-hard-to-use/1032016
- https://www.home-assistant.io/docs/templating/debugging/
- https://community.home-assistant.io/t/sensor-template-yields-unknown-in-configuration-but-works-in-dev-tool-template/369038
- https://community.home-assistant.io/t/trigger-template-sensor-unexpectedly-reset-to-zero/931473

**Exact Totem requirement**

- **Product.** Every flow has history and undo. Any flow can be rehearsed against yesterday before it touches the house. Text and visual editing are two views of the same thing, and notes survive both.
- **UX.** "This revision would have run 4 times yesterday; here is what it would have done differently from the current one." A semantic diff per save. A text form for people who keep configuration in git.
- **Architecture.** A save appends `flow.revision@1 {flow_id, revision, body, notes, author, provenance}`; nothing is overwritten (TOT-018). Flow inputs and outputs are typed by schemas; there is no core template language. Replay feeds stored events through a revision in dry-run and diffs emitted intents against what happened; shadow mode logs `action.intent@1` without routing to actuators (TOT-019). Agent-authored revisions carry `llm_derived` provenance and pass the same gate.

---

### 2.4 Long-tail pains that still shape the design

| ID | Pain | Track | Evidence | Sources |
| --- | --- | --- | --- | --- |
| **L01** | The review queue ended in a freeze and unappealable curation | DEV | 1,040–1,071 open pull requests on 2026-12-01 (two retrievals); 19 open versus 2,349 closed new-integration requests; the oldest open one is 403 days old; curation "can't" be applied for | [freeze post](https://contributors.home-assistant.io/blog/2026/12/01/new-integrations-go-to-the-marketplace/), [open new-integration PRs](https://github.com/home-assistant/core/pulls?q=is%3Apr+is%3Aopen+label%3Anew-integration+sort%3Acreated-asc), [stale after cut-down](https://github.com/home-assistant/core/pull/175855), [2022 WTH](https://community.home-assistant.io/t/wth-why-does-it-take-more-than-half-a-year-to-get-your-pr-reviewed-by-a-core-developer/471647) |
| **L02** | Quality-scale bureaucracy: 54 human-judged rules, reset in 2024 | DEV | All grades dropped in November 2024; 379 of 1,453 documented integrations (26.1%) hold a tier; one pull request flipped 69 already-met rules across 50 integrations | [2024 rework](https://contributors.home-assistant.io/blog/2024/11/20/integration-quality-scale/), [rules](https://contributors.home-assistant.io/core/quality-scale/), [bookkeeping PR](https://github.com/home-assistant/core/pull/192084), [catalogue data](https://www.home-assistant.io/integrations/data.json) |
| **L03** | The developer loop restarts the house: reload does not reload code | DEV | One developer's telemetry over 158 restarts: median 97 s restart versus 2.2 s with a community hot-reload tool; the documented scaffold command was broken for about four months | [hot-reload project](https://github.com/davidcoulson/ha-hot-reload), [scaffold issue](https://github.com/home-assistant/core/issues/128639), [forum explanation](https://community.home-assistant.io/t/hotreload-with-docker-devcontainer/534884) |
| **L04** | Custom cards have no types, documentation or helpers; frontend components keep being removed | DEV | An engineer with 11 years of frontend experience: "I gave up"; four components removed in 2026.12; cards move to ZIP packaging | [WTH cards](https://community.home-assistant.io/t/wth-why-is-building-custom-cards-so-hard/803906), [component removals](https://contributors.home-assistant.io/blog/2026/11/25/frontend-component-updates-2026.12/), [ZIP change](https://contributors.home-assistant.io/blog/2026/11/24/dashboard-cards-zip-files/) |
| **L05** | Python-only extension model | DEV | A 1,000-line Node.js project told to run as a sidecar over MQTT; a 2021 request for sandboxed polyglot code closed; Go and Rust projects live around HA rather than in it | [architecture #490](https://github.com/home-assistant/architecture/issues/490), [Node.js thread](https://community.home-assistant.io/t/integration-development-using-existing-js-code/348609), [Go daemon](https://github.com/SukramJ/openccu-loom), [Rust core](https://github.com/jcrigby/marge) |
| **L06** | Silent domain shadowing: a custom integration can replace a built-in one | DEV | An official integration hidden by a community one; the lead maintainer called it a feature and closed the issue | [core #169994](https://github.com/home-assistant/core/issues/169994), [file-structure docs](https://contributors.home-assistant.io/core/integrations/file-structure/), [warning icon PR](https://github.com/home-assistant/frontend/pull/22295) |
| **L07** | Install-method churn and the "unhealthy" update lockout | OPS | Two install methods and 32-bit removed in 2025.12; 14,571 installs (1.9%) still report them; "unhealthy" blocks most updates | [deprecation](https://www.home-assistant.io/blog/2025/05/22/deprecating-core-and-supervised-installation-methods-and-32-bit-systems/), [removal](https://www.home-assistant.io/blog/2025/12/03/release-202512/), [resolution centre](https://contributors.home-assistant.io/os/supervisor/resolution-center/), [unsupported software](https://www.home-assistant.io/more-info/unsupported/software/) |
| **L08** | Blueprint dead ends: one-way "take control", no composition, no per-instance memory | AUTO | A guide computes 40 near-identical automations for 10 rooms, 80 with two lighting conditions; no UI blueprint editor | [blueprint docs](https://www.home-assistant.io/docs/automation/using_blueprints/), [WTH memory](https://community.home-assistant.io/t/wth-can-t-automations-and-blueprints-remember-anything-between-runs/1035148), [40-automation guide](https://community.home-assistant.io/t/advanced-automations-in-home-assistant/1004074), [no editor](https://community.home-assistant.io/t/blueprint-yaml-code-not-showing-while-choosing-edit-in-yaml/961228) |
| **L09** | Automation editor regressions | AUTO | A 650-line script pinned a CPU core after the 2025.9 redesign (*anecdote*); two frontend issues call the editor "unusably slow" | [2025.9 thread](https://community.home-assistant.io/t/automations-editing-is-stilly-now/930443), [frontend #28753](https://github.com/home-assistant/frontend/issues/28753), [frontend #55519](https://github.com/home-assistant/frontend/issues/55519), [no revert](https://community.home-assistant.io/t/option-to-revert-previous-automation-ui/927952) |
| **L10** | Conversations forget and the evidence disappears | VOICE | Context expires after a hard-coded five minutes; it is per satellite; debug keeps ten runs in memory and loses them on restart | [5-minute WTH](https://community.home-assistant.io/t/wth-the-assist-conversation-context-expires-after-a-hard-coded-5-minutes/1034772), [per-satellite WTH](https://community.home-assistant.io/t/wth-multiple-assist-satellites-can-t-share-one-conversation/1034769), [10 runs](https://community.home-assistant.io/t/wth-can-t-i-keep-more-than-10-assist-debug-runs/1035585), [lost on restart](https://community.home-assistant.io/t/wth-are-assist-debug-runs-lost-on-every-restart/1035587) |

### 2.5 Contradictions and soft numbers resolved

| # | Claim as received | Resolution |
| --- | --- | --- |
| 1 | The 2026.11 naming thread is quoted with 151 votes, 720 likes, 207 replies, 208 posts, and 5,652 or about 5,900 views | Different metrics of one thread: 151 is the topic vote count, 720 the sum of post likes, 208 posts is 207 replies plus the opener, and the views were read at different times. All are cited with their metric named |
| 2 | The 2026 access-control WTH: 633 votes versus 430 likes and 67 posts | Topic votes versus post likes; both kept, labelled |
| 3 | The rename WTH: 270 votes versus 39 upvotes, 27 replies | 270 is the topic vote count; 39 is likes on the opening post |
| 4 | Open pull requests in core: about 1,071 versus 1,040 | Two retrievals on the same day by different methods (web listing and search API). Reported as a range |
| 5 | "500–750+ day review queues" | Not verified. The longest currently open new-integration request found is 403 days (opened 24 October 2025). Used 403 |
| 6 | "74% of core integrations unscored" could not be verified by the developer track | Topic 26's catalogue data supports a nearby, more precise statement: 379 of 1,453 (26.1%) hold a tier; the other 73.9% are unscored (734), legacy (271) or internal (69). "Unscored" alone is 50.5% |
| 7 | "5–15 breaking changes per release" | An estimate from a sample. Topic 26's count is 243 across 23 releases, ranging from 1 to 45. The count is used |
| 8 | Marketplace "adopted by 58.1% of active installations" versus HACS on 23.3% | The Marketplace integration is set up by default, so 58.1% measures presence (roughly, installs on 2026.11 or later), not a choice to run community code. 23.3% is the opt-in signal |
| 9 | Install base: "over a million" versus 749,225 versus two million | Three different things: a 2024 blog statement, opt-in analytics on 2026-12-01, and the foundation's 2025 claim. The last two are used, labelled |
| 10 | Per-surface dashboard defaults became per-user in "2025.12" or in "2026" | Unresolved. One forum source dates the change to 2025.12; the complaint thread is from WTH 2026. Both are stated |
| 11 | Area-prefixed entity IDs arrived in "2026.6" or "2026.8" | Unresolved inside one track report: the issue cited is against 2026.6, the chronology paragraph says 2026.8. The issue is cited; no release is asserted |
| 12 | Subscription price "$65/year ($6.50/mo equivalent)" | The arithmetic does not hold ($65 a year is about $5.42 a month). The price is left out of the argument; the only claim used is that a paid subscription is the zero-configuration path |
| 13 | Pattern miner: 4,760 events "in its first 12 days" versus "day 1" | Inconsistent inside one track report. Cited once with the inconsistency named (P13) |
| 14 | Voice latency ranges from under a second to minutes | Not a contradiction: host, model and pipeline differ. Benchmarks are labelled synthetic best cases; household waits are labelled anecdotes |
| 15 | Wake-word "95% versus 30%" | One commenter's household. Labelled anecdote; no aggregate accuracy data exists |
| 16 | "4,000 pairings in 22 months", "120 hours", "99% of dashboards broken", "25,000 entities", "20 attempts" | Each is one person's report and is labelled so. They show the failure mode, not its rate |
| 17 | A "20-hour setup" figure | No survey exists. The published range is 10–40 hours from guides; 20 is a midpoint and is not quoted as a fact |
| 18 | A "30–40% multi-step failure rate" for language-model control | Appeared only in a vendor blog; the voice track declined to use it and so does this document |
| 19 | One source URL from the voice track contains a path segment that trips this repository's local-path lint | Omitted from this document. The claims it supported are carried by other cited sources |
| 20 | Are the cited links real? | All 397 URLs in section 6 were re-requested while writing. 381 answered directly. 13 redirect to the same content (seven forum threads to a canonical slug with the same topic number, three issues to a renamed repository, three to a moved host or slash variant). Two answered with bot or interstitial pages. One (the 400-device write-up) answered with a payment-required status, so its 40-hour figure rests on the track's earlier retrieval. URLs are kept exactly as the tracks recorded them |

---

## 3. Pain-to-Killer-Feature Matrix

### 3.1 The matrix

Layer names: **Flow** (wiring and flow engine), **Adapter** (protocol, storage, policy and other server-side adapters), **Client** (apps, CLI, renderers), **Hosting** (supervisor, isolation, links, updates, registry), **Security** (grants, provenance, secrets), **AI** (agent, patterns, voice). "Rules check" cites [PRINCIPLES.md](../../PRINCIPLES.md) principles as Pr-n and [RULES.md](../../RULES.md) rules as R-n (not to be confused with pain IDs P01–P20), and names the rung of the "where does a new feature go?" ladder.

| Pain ID & Name | Totem Layer (Flow / Adapter / Client / Hosting / Security / AI) | Killer Totem Feature | Primitives & Schemas Used | Rules/Principles Check | Structural Guarantee (Why HA Can't Easily Copy This) |
| --- | --- | --- | --- | --- | --- |
| **P01** Admin or ghost | Security, Client | **Access in 30 seconds:** role templates, QR invites, expiring guest links, a who-can-do-what matrix | Grant (time-window constraints, `ask`), Path (person and client principals); `invite.created@1`, `grant.issued@1`, `grant.expired@1` | Pr-10, R-7. Constraints are a core change: decision record needed. Templates are policy-adapter data (ladder rung 2) | The grant check sits on the only path an event can take. HA's permission checks would have to be added to every service call, card and custom integration |
| **P02** Phone cannot open the door | Hosting, Client | **One session, any network:** LAN and relay raced in parallel, cache-first paint, pending/confirmed controls | Route (`latest` for views, `reliable` for requests), retained schemas; `link.state@1`, request events with `deadline_ms` | Pr-9, R-3, R-8. Link adapters and client: rung 2 | Session identity is a key plus a grant, not a browser origin. HA's app is a webview bound to two origins, so a switch is a reload by construction |
| **P03** Presence lies | Adapter, Flow | **Honest presence:** fused, confidence-scored, goes `unknown` when stale; critical actions need confidence | Event (`quality`, `source_time`), Grant (confidence condition); `presence.observation@1`, `presence.fused@1`, `anomaly.detected@1` | Pr-5, Pr-6, R-4. Rung 2 plus schemas (rung 3) | Quality and source time are in every event envelope. HA's state is one string per entity with no confidence or staleness field |
| **P04** Identity welded to names and hardware | Adapter, Client | **Rename anything, replace anything:** impact preview, swap wizard, continuous charts | Path (many mounts, aliases) over immutable thing id; `thing.renamed@1`, `thing.replaced@1`, `name.parts@1` | Pr-6, R-9, PRIMITIVES invariant 1. Naming adapter rung 2; replace semantics need a decision record | Routes, grants and history pin to the id. HA's entity ID is the key in automations, templates, dashboards and statistics; separating it is a data migration for every install |
| **P05** Setup tax | AI, Adapter, Hosting | **Approve, don't configure:** discovery, clean names and rooms proposed in one batch | Adapter (stacked, discovery), Schema (tier), Grant (`ask` batch); `discovery.seen@1`, `thing.announced@1`, `mount.proposed@1` | Pr-1, Pr-10, R-1. Rung 2 and rung 3 | Schema tier and many-to-many mounts are data-model facts. HA's single area per device and per-integration category conventions are in the registry schema |
| **P06** Hand-built dashboards | Client, Adapter | **The view builds itself:** standing queries composed per client, ranked by now | Route (`latest`, coalesced), Schema (presentation contract); `view.spec@1`, `view.model@1`, `client.capabilities@1` | Pr-9, R-8. View adapter rung 2. Tension 1 below | A view is a query, so new things appear without editing. HA's dashboard is a stored document that third-party cards read through private frontend internals |
| **P07** Notify devices, not people | Adapter, Flow | **Tell a person, know it arrived:** escalation and visible dead letters | Path (person), Route (`reliable`, dead-letter), Grant (rate limit per flow); `notify.request@1`, `notify.delivery@1` | Pr-4, R-3, R-4. Rung 2 | Delivery class and acknowledgement are route properties. HA's notify target is a per-registration service name |
| **P08** Single point of failure | Hosting, Adapter | **Blast radius of one:** per-adapter restart and rollback, plus a house-without-the-brain sheet | Adapter (supervised, isolated), retained schemas; `adapter.lifecycle@1`, `fallback@1` | Pr-1, R-2. Rung 2; supervisor work is core | Adapters are separate processes or WASM instances. HA integrations share one interpreter and one event loop |
| **P09** Breaking-change train | Hosting, Flow | **Preflight:** replay your last ten days through the new version and list what changes | Schema (immutable majors, translation adapters), Event log; `update.preflight@1`, capability diff | PRIMITIVES decision 5, R-enforcement list (capability-diff gate). Rung 2 | Per-adapter versions and a replayable log exist by construction. HA ships core and all integrations on one train with no household-specific diff |
| **P10** No answer to "why" | Adapter, Client | **One-tap why:** a causal timeline for any change, in app, CLI and chat | Event (`trace_id`, `caused_by`, provenance, bus-stamped); `why.query.request@1`, `why.answer@1` | Pr-3, Pr-10, R-4. Envelope is core (decision record); query adapter rung 2 | Causality is written by the bus on every event. HA records context per automation run in a five-slot ring and loses it at integration boundaries |
| **P11** Silent failure | Adapter, Flow | **House health:** failure is an event, every route has a health line, one digest | Route (dead-letter, health), bus-issued `request.rejected`; `action.failed@1`, `route.health@1`, `route.degraded@1`, `thing.silent@1` | R-4, PRIMITIVES invariant 6. Rung 2 | The bus answers failed requests itself. In HA a failed action is a log line unless the automation author handled it |
| **P12** Ghost triggers, lost timers | Flow, Adapter | **Restart-proof flows:** quality-gated triggers, durable waits, declared concurrency | Event (`quality`), Route (delivery class, idempotency key); `flow.resume@1`, `adapter.lifecycle@1` | Pr-5, R-6 (timers live in a storage adapter). Rung 2. Tension 2 below | Availability is metadata, so there is no `unavailable` value to trigger on. HA encodes it as a state string that every trigger sees |
| **P13** Jarvis gap | AI | **Proposals with evidence:** starter flows in ten minutes, habits later, a trust ladder | Event (provenance to mine only human actions), Grant (`shadow`, `ask`, `allow` per flow); `suggestion.proposed@1`, `anomaly.detected@1` | Pr-10. Rung 2. Tension 5 below | Provenance and causality are already on every event. Each HA add-on that tried this in 2026 had to infer who did what |
| **P14** Community code breaks on core bumps | Hosting | **Private dependencies:** every adapter has its own closure, runtime and rollback | Adapter (isolated, signed manifest); `adapter.lifecycle@1 {install_failed}` | Pr-1, R-1, R-2. Host runtime | There is no shared package set to conflict in. HA resolves one environment for every integration |
| **P15** Unsandboxed, unsigned, discovery-less Marketplace | Security, Hosting | **Permissions you can read, enforced below the adapter:** signed artifacts, egress allowlists, capability diff, discovery parity | Grant (bus plus sandbox), opaque secret handles; manifest, `discovery.seen@1` | R-7, PRIMITIVES invariants 7–8 and decision 6. Tension 3 and 7 below | Enforcement is at the process or WASM boundary. HA's extensions are imported modules with the server's own authority |
| **P16** Fragile backups and history | Adapter | **Recovery kit:** small verified export, restore with a cursor, storage with a budget | Schema (retention class), Adapter (storage, backup); `backup.manifest@1`, `restore.progress@1`, `system.retention@1` | Pr-8, R-6. Rung 2. Tension 2 below | The hard-to-recreate state is small and separate from history. HA's backup is one archive of configuration plus a large database |
| **P17** Radios eat weekends | Adapter | **Portable mesh map and a swap wizard;** commissioning you can read | Path (thing id separate from radio address), stacked adapters with health per hop; `radio.map@1`, `commission.state@1` | Pr-2. Rung 2 | Names, rooms, flows and history hang off the thing id, so a radio rebuild is not a home rebuild. HA entities are created by the radio integration and keyed by it |
| **P18** LLM with ambient authority | Security, AI | **Agent on a leash:** scoped sight, two-phase actuation, injection cannot reach an actuator | Grant (per agent, egress, rate, `ask`), Event provenance, ephemeral schemas; `action.proposed@1`, `action.dry_run@1`, `context.over_budget@1` | Pr-10, R-3, R-4, PRIMITIVES invariants 9 and 11. Rung 2 | The check is on the bus, after the model. HA's model holds a tool handle built from a global exposure flag |
| **P19** Voice front end | AI, Adapter | **Every stage swappable and observable under one deadline;** nearest satellite wins | Adapter per stage, Route (`reliable` for commands and playback completion); `wake.detected@1`, `playback.completed@1`, `selector@1`, `voice.unmatched@1` | Pr-1 (no privileged built-in intents), Pr-4. Rung 2 | Policy (arbitration, intent priority) is adapter data. In HA first-wins and built-in intent precedence are core behaviour |
| **P20** Unsafe authoring | Flow, Client | **Rehearse before you ship:** revisions, replay, shadow mode, typed inputs | Event (flow revisions as events), Schema (typed inputs and outputs); `flow.revision@1`, `action.intent@1`, `flow.replay.result@1` | R-3, topic 26 open question 3 (text form kept). Rung 2 | Intent and effect are different events, so a rehearsal is real. HA's engine calls services directly; a dry run needs every action reimplemented |
| **L01** Review queue and freeze | Hosting | **Self-serve publish with a machine gate;** humans review only dangerous grants | Adapter manifest, Grant (capability diff) | R-1, R-enforcement list. Tension 7 below | There is no core tree to merge into. HA's quality signals, discovery and review were attached to living in Core |
| **L02** Quality-scale bureaucracy | Hosting | **Badges computed from behaviour:** conformance run plus observed health | Route health, schema validation counters | Open question 4 in topic 26 | Trust derives from signed facts and telemetry, not a hand-kept checklist that can be reset |
| **L03** Restart-driven developer loop | Hosting, Client | **`totem dev`:** hot-swap an adapter in under a second against replayed traffic | Adapter (isolated instance swap), Route (drain and move) | Pr-11. Rung 2 (CLI) | An adapter is a process behind routes, so swapping it is a supervisor operation. HA imports Python modules once per process |
| **L04** Custom card developer experience | Client | **Typed renderer kit** generated from the schema registry | Schema (presentation versions), sandboxed renderer | Pr-9, R-8 (generated surfaces) | Renderers get a typed view model, not a private application object |
| **L05** Python-only | Hosting | **Any language:** WASM components and confined processes with the same manifest | Adapter (language-neutral contract), Schema | Pr-1, Pr-11 | Adapters exchange schema payloads over a boundary, never objects in a shared heap |
| **L06** Domain shadowing | Security | **One owner per path, replacement is a granted mount with a diff** | Path (ownership), Grant (`mount`) | Topic 26 implication 5 | Identity is an id issued by the tree, not a string a folder name can claim |
| **L07** Install-method churn | Hosting | **One runtime:** a single binary; health is per capability, never a global lock | Adapter, `adapter.lifecycle@1` | Pr-1, R-2 | Every capability is an adapter, so no install method lacks one |
| **L08** Blueprint dead ends | Flow | **Parameterised flows:** one logic revision, many instances, per-instance state, explicit forks | `flow.revision@1`, `flow.instance@1`, mounts resolved at run time | Pr-4 | Instances reference a revision; forking keeps the parent link |
| **L09** Editor regressions | Client | **Many editors, one artifact:** text, visual and agent clients over the same revision schema | Schema, Route (subscribe to a subtree) | Pr-9 | No editor is privileged, so a bad one can be replaced without touching the engine |
| **L10** Forgetful conversations | AI, Adapter | **Conversation is a thing:** it follows the person across rooms; retention is a setting | Path (conversation), Event (`utterance@1`, `reply@1`), storage policy | R-4, R-6 | Turns are events with traces, not a session object with a timer |

**Coverage check.** Every track has at least three rows: WAF (P01–P03, P06–P08), OPS (P02, P04, P08, P09, P14, P16, P17, L07), AUTO (P10–P12, P20, L08, L09), ONB (P04–P06), VOICE (P13, P18, P19, L10), DEV (P14, P15, L01–L06).

### 3.2 What Totem cannot fix by architecture

Stated plainly so nobody plans around a promise the design does not make:

- **Physics and datasets.** Microphones, enclosures, echo cancellation and wake-word training data (P19). Totem makes stages swappable and failures visible.
- **Vendor business decisions.** Paid developer plans, short-lived tokens, cloud-only hardware (P05). Totem can broker sign-in and label the cost before install; it cannot make a vendor's API free.
- **Protocol and firmware faults.** Mesh instability, controller memory formats, border-router bugs (P17). Totem protects identity, names, flows and history from the rebuild.
- **Mobile operating systems.** Background location limits and push delivery (P03, P07). Totem fuses several signals and reports honestly when one goes quiet.
- **Ecosystem size.** HA has over a thousand integrations in its registry. A clean identity model does not add hardware support; the bridge to a running HA (TOT-026) and the registry flywheel (TOT-027, TOT-028) do.

### 3.3 Principle Tensions & Founder Decisions Surfaced

Per PRINCIPLES.md, where user demand pushes against a principle the tension is written down with a proposed resolution and a decision for the founders, not resolved quietly.

| # | Tension | Why users push | Proposed resolution that keeps the principle | Founder decision needed |
| --- | --- | --- | --- | --- |
| 1 | **"No UI in the core" (Pr-9) versus a gorgeous app in the first five minutes** | P02 and P06 are ranked 2 and 6; a platform without a great default client loses the household | The first-party app is a client shipped in the box that uses only the public API and the same presentation schemas as any other client. View composition lives in a removable view adapter. CI boots the core with no client and no view adapter and passes conformance | Is the reference app in this repository or its own? Is "works with zero clients installed" a release gate? |
| 2 | **"The core stores nothing" (Pr-8) versus effortless history, backups, durable timers and habit mining** | P10, P12, P13 and P16 all need stored events; a 10-day default is enough for "why" and anomalies but one community project found it too short for habits | Keep the core at zero writes. Ship a default storage adapter (10 days) and a commit store for flow waits and grants, both removable, and announce the truth at boot in `system.retention@1`. With storage removed, waits degrade to in-memory and the flow card says so. Offer an opt-in long "habits" profile with its disk cost shown | Confirm the 10-day default. Is the commit store part of the default profile? Is the habits profile 90, 120 or 365 days? |
| 3 | **"No privileged built-ins" (Pr-1, R-1) versus instant discovery out of the box** | P05 and P15: HA's freeze post admits Marketplace integrations lack discovery | Discovery adapters ship in the box under the same manifest and grant rules; `discovery.seen@1` is a public schema; any registry adapter may declare matchers. The in-box set is a signed default bundle (data), removable like anything else | Which adapters are in the default bundle, and who signs it? |
| 4 | **"Replacing hardware mints a new id" (PRIMITIVES decision 1) versus "my replacement should just work"** | P04: users want history and flows to carry over; safety says a new lock must not inherit an old lock's grants | `thing.replaced@1` re-points mounts, routes and history after a preview. Grants on ordinary schemas follow; grants on safety-critical schemas are re-asked once. The current workspace follows grants to the replacement by default (review finding H3); this proposal narrows that | Accept "follow, except safety-critical re-ask"? |
| 5 | **"It drives things for you" (Pr-10) versus "proactive software that is wrong gets turned off"** | P13 wants initiative; P03's "Home Annoyance" story shows the cost of acting wrongly | New behaviour is always a proposal. The ladder is propose → shadow → ask → allow, per flow, widened only by a person. Safety-critical schemas never reach `allow` from a proposal without an explicit separate choice | What is the default number of shadow days or asked runs before a flow may be offered `allow`? |
| 6 | **"The server knows nothing" (Pr-8) versus zero-configuration remote access and brokered cloud sign-in** | P02 and P05: users will not forward ports or create vendor developer projects | The relay is a blind transport adapter: it forwards ciphertext between keys pinned at claim time. Brokered sign-in holds only the client registration; refresh tokens are sealed locally by the vault adapter and adapters see handles. Self-hosted relay and bring-your-own tunnel are equal adapters | Does Totem operate a relay and a sign-in broker? Free tier, paid, or both? Who is the legal operator? |
| 7 | **"Everything is an adapter" with an open registry versus household trust** | P15: users want to know what is safe; L01: authors reject unappealable curation | Badges are computed facts (signed, conformance passed on a date, observed health, grants requested). "Verified" is policy metadata, never a different runtime. Human review is reserved for manifests requesting dangerous capabilities, with published criteria and an appeal (re-run the gate) | Who operates the registry and the review of dangerous grants? Is observed-health telemetry opt-in per install? |
| 8 | **"No device words in the core" (R-9) versus safe defaults for locks, garages and alarms** | P01 and P18 need "children cannot unlock doors" to hold without configuration | Risk class is schema metadata delivered as signed catalog data; the core only knows `safety_class`, never what a lock is. Role templates in the policy adapter reference the class. The workspace already has a critical safety class on schemas | Who owns risk classification: the schema author, the policy adapter, or both with the stricter winning? |
| 9 | **Agent-first authoring (Pr-10) versus text-first, reviewable flows** | P20: 403 votes for comments surviving, 132 for version history; topic 26 records users asking to keep text configuration | Flows are revisioned data with a canonical text form; the agent is an author and reviewer under the same replay gate, never the only door | Confirm text form is a release requirement, not a later export |
| 10 | **Day-one hardware coverage versus "never host HA's code in process"** | P05: a migrant's ten-minute experience depends on their existing hardware appearing | Bridge to a running HA over its public APIs first (topic 26 open question 2); mirror things with their names and rooms; never import its Python modules into Totem | Is the bridge in the default bundle for the first release? |
| 11 | **Ephemeral schemas never reach LLM adapters (R-4) versus voice and presence that need audio and precise location** | P03 and P19 need exactly the data users most want protected | Audio travels as short-lived stream handles to the speech adapter only; the language-model adapter receives text. Precise location feeds the presence adapter; other subscribers get the fused zone. Subscriber class is fixed per principal, not chosen per route (review finding C5) | Confirm subscriber class is bound to the principal |
| 12 | **All adapters isolated versus first-run speed on small hardware** | P02 and P05 budgets assume a fast boot on an appliance | Measure before deciding. Proposal: isolate all third-party code always; allow vetted in-box Rust adapters to be compiled into the composition binary (never into the core crate) behind the same public API, as architecture.md §5 already proposes | Accept in-box co-located adapters if the public-API-only lint holds? |

---

## 4. The "10-Minute First-Run Magic" Spec

### 4.1 Ground rules

- **Who.** One adult who has never edited a configuration file, a phone, home Wi-Fi, and a typical starter set of hardware (a few mains-powered lights or plugs, a lock or door sensor, a speaker or TV, perhaps one cloud account).
- **Two entry points, one script.** (A) A Totem appliance with radios built in (listed as an open idea in PRINCIPLES.md). (B) One install command that starts the same single binary on an existing machine; the exact command is a packaging decision and is not specified here.
- **The user's whole job** is five approvals: claim, add what was found, confirm rooms, invite people, accept starter flows. Everything else is proposed.
- **All times are targets** to be measured on reference hardware; none is a benchmark. Each stage lists a fallback so a miss degrades, not blocks.
- **No new hand-written endpoint is needed.** Every step uses the surface the workspace already has: `GET /v1/health`, `GET /v1/events` (stream, filtered by path glob), `POST /v1/events`, `POST /v1/requests`, `POST /v1/approvals/{id}`, `GET /v1/paths`, `GET /v1/schemas`, `GET /v1/grants`. New behaviour arrives as schemas and adapters (RULES ladder rungs 2 and 3).
- **Default bundle.** Signed catalog data naming the in-box adapters: policy, HTTP API, default storage, commit store, vault, link (LAN and relay), discovery (mDNS, SSDP, Bluetooth LE), radio hosts where radios exist, naming, view, presence, notify, flow engine, agent, causality, health and the HA bridge. Each is removable (R-2).

**Timeline at a glance**

| Window | Stage | User does | User sees at the end |
| --- | --- | --- | --- |
| 0:00–1:30 | Boot and remote access | Plugs in or runs one command; scans one QR | "Your home is online: at home ✓ away ✓" |
| 1:30–3:30 | Discovery and identity | Taps "Add all", then "Looks right" on rooms | 14 things with clean names in 5 rooms; diagnostics tucked away |
| 3:30–5:30 | Adaptive client | Nothing; tries a light | Rooms with live pills, a "now" strip, a fallback health badge |
| 5:30–7:30 | Household | Picks people and roles; shows QR codes | Partner, child and a cleaner with the right access |
| 7:30–10:00 | Jarvis | Says or types one request; accepts 2–3 proposals; saves the recovery kit | Flows in shadow, a "why" timeline, a recovery kit |

### 4.2 Stage 1 — 0:00–1:30 Zero-Friction Boot & Instant Remote Access

**What the user experiences**

1. `0:00` Power on (appliance) or run the install command (binary). A QR code is on the appliance and in its quick-start card; the binary prints one in the terminal.
2. `0:15` The user points the phone camera at the QR. The Totem app (or a web client if the app is not installed) opens on "Claim this home".
3. `0:30` The phone creates a passkey with one biometric prompt. No password, no email, no account form.
4. `0:45` One toggle, on by default for the appliance: "Reach your home when you are away". No ports, certificates, dynamic DNS or proxy are mentioned because none exist.
5. `1:30` A card reads "Your home is online: at home ✓ away ✓" with the measured round-trip time for each.

**System choreography**

```text
t+0.0s  supervisor starts: path tree, bus, schema registry, grant table (empty => fail closed)
t+0.5s  http-api adapter ready            GET /v1/health -> {status: "starting", adapters_ready: 1/17}
        emits adapter.lifecycle@1 {adapter, state: ready, elapsed_ms}       (one per adapter, as each finishes)
        emits system.boot@1 {build, profile: "standard"}
        emits system.retention@1 {events: "10d", commit_store: true, core_writes: false}
t+2.0s  link-lan adapter ready: advertises a claim service on the local network
        claim token (one-time, short-lived) is in the QR together with the hub public-key fingerprint
t+15s   client -> POST /v1/requests   schema claim.request@1 (ephemeral)
            {claim_token, client_public_key, passkey_attestation}
        policy adapter verifies, creates the root human principal and its first client principal
        emits claim.completed@1 {person: /people/p-01, client: /people/p-01/clients/c-01}
        emits grant.issued@1 {principal: /people/p-01, template: "owner"}
t+45s   client -> POST /v1/requests   schema link.enable.request@1 {transport: "relay"}
        link-relay adapter opens one outbound connection (its manifest egress: the relay host only)
        emits link.state@1 {transport: relay, state: up, rtt_ms}            (retained, latest)
t+50s   client now holds a link set {lan candidates, relay}; it races them and keeps one session
        emits link.state@1 {client: c-01, transport: lan, rtt_ms}           (retained, latest)
```

**Contracts builders can rely on**

- **Progressive boot.** The API answers before any other adapter is ready and reports readiness per adapter. A slow adapter emits `adapter.lifecycle@1 {state: slow}` with its elapsed time; it never delays another adapter.
- **Claim security.** The claim token is single-use, expires in minutes and is an ephemeral schema: it is never stored and never delivered to an LLM adapter (PRIMITIVES invariant 11). The root principal is the only one who can raise grants (PRIMITIVES decision 3). If the claim window lapses, a physical action (button on the appliance, a command on the host) opens a new one; that is the local recovery path R-2 requires.
- **One session, not two URLs.** The client's identity is its key and its grant. The session survives a change of transport: subscriptions and pending requests are not torn down when the phone moves from Wi-Fi to cellular. The client needs no SSID list and no location permission to connect.
- **Blind relay.** Client and hub authenticate each other with the keys exchanged in the QR; the relay forwards ciphertext. There is no certificate for the user to obtain or renew. Link health and key rotation are events (`link.state@1`, `link.key_rotated@1`), so an expiry can never be silent.
- **Budgets (targets).** Health endpoint answering within 2 s of process start; claim completed within 60 s of scanning; relay up within 10 s of enabling.
- **Fallbacks.** No internet: the home is claimed and usable locally; the "away" tick is grey with "will connect when the internet is back". Relay declined: the card offers bring-your-own link adapters later; nothing else changes.

### 4.3 Stage 2 — 1:30–3:30 Passive Auto-Discovery & Smart Identity

**What the user experiences**

1. `1:30` "Looking around your home…" fills in live: "Found 14 things from 5 makers".
2. `2:00` A sheet lists what was found in plain words, grouped by maker, each with what Totem needs: "nothing", "sign in to your account", or "press the button on the bridge". One primary button: **Add all recommended**. Each maker line expands to a readable permission summary.
3. `2:20` For a cloud account, the vendor's own sign-in page opens and closes. The user never creates a developer project or pastes a key.
4. `2:45` A room board appears with things already placed: "Kitchen: Ceiling light, Counter strip, Coffee plug". Chips can be dragged. One button: **Looks right**.
5. `3:30` Every thing has a clean name. A quiet line says "23 diagnostics hidden". Nothing on screen contains a model code, an address or a serial fragment.

**System choreography**

```text
discovery adapters (mdns, ssdp, ble; radios scan only after the user allows joining) emit, for each sighting:
  discovery.seen@1 {transport, fingerprint, hints: {maker?, model?, advertised_name?}, signal?}
      provenance: external_untrusted        <- advertised names are untrusted text (PRIMITIVES invariant 9)
      retention: ephemeral-by-default       <- sightings are not history

registry adapter matches fingerprints against the signed catalog and emits:
  adapter.suggested@1 {candidates: [{adapter, version, signed_by}],
                       discovers: auto|needs_address, auth: none|local_pairing|brokered_oauth,
                       cost: free|paid_vendor_plan, grants_requested: {bus: [...], sandbox: [...]}}

client -> POST /v1/requests   adapter.install.request@1 {adapters: [...]}       (one batch)
  policy: effect = ask  -> approval event -> client shows the permission summary
client -> POST /v1/approvals/{id}  {decision: approve}
  supervisor: fetch signed artifact, verify, start isolated, wait for health gate
  emits adapter.lifecycle@1 {state: installing|ready|install_failed, reason?}

brokered sign-in (per cloud adapter):
  adapter emits auth.required@1 {adapter, provider}
  vault adapter + broker complete the vendor flow; refresh token is sealed locally
  adapter receives only a handle such as secret://vendor_oauth
  emits auth.completed@1 {adapter}                                             (no token in any event)

each adapter emits, per thing it found:
  thing.announced@1 {thing_id, kind_hint, schemas: [{name, tier: primary|diagnostic|config,
                     retention: ephemeral|retained|stored}], suggested_mounts: [...], evidence: [...]}

naming adapter emits:
  name.parts@1 {thing_id, label, room?, function?, aliases: [], confidence}    (retained)
agent adapter emits ONE batch proposal:
  mount.proposed@1 {items: [{thing_id, mounts: ["/house/kitchen/ceiling-light", ...], confidence, basis}]}
client -> POST /v1/approvals/{id} {decision: approve, edits: [...]}
  emits thing.mounted@1 per thing                                              (paths now resolve)
```

**Contracts builders can rely on**

- **Discovery parity.** `discovery.seen@1` is a public schema. Any adapter in the registry may declare fingerprint matchers in its manifest and is suggested exactly like an in-box adapter. The conformance suite fails an adapter that declares `discovers: auto` and finds nothing in the reference lab.
- **Honest listings before install.** The suggestion shows whether the adapter discovers automatically, needs an address, needs a paid vendor plan, and which hosts and radios it will use. A paid-plan requirement is never discovered after install.
- **Names.** The naming adapter builds a label from function and room ("Ceiling light", "Front door lock"), disambiguates duplicates by room and then by ordinal, and never emits a hardware identifier. Advertised names are hints with `external_untrusted` provenance and are sanitised before display. Names are `name.parts@1` data; the thing id never changes when a name does. Every earlier name stays as an alias for voice and search.
- **Rooms.** Evidence for a room proposal: rooms already named in a linked cloud account, advertised names, radio neighbourhood, and (later) co-activation. Each item carries a confidence and its basis; low-confidence items land in an "unsorted" tray rather than a wrong room. A thing can be mounted in more than one place (`/house/kitchen/door-to-dining` and `/house/dining/door-to-kitchen`).
- **Clutter control.** Only `primary`-tier schemas appear in views, voice and agent context. Diagnostic and config tiers sit behind "show diagnostics" and a separate read grant. A manifest announcing more than a threshold of primary schemas per thing fails conformance.
- **Coming from Home Assistant.** If a running HA is detected on the network, the sheet offers "Bring over your Home Assistant home". The bridge adapter connects over HA's public APIs with a token the user approves, mirrors things with their existing names and areas, and marks them as bridged. HA keeps running; nothing is imported into Totem's process.
- **Budgets (targets).** First sighting within 5 s of a discovery adapter being ready; suggestion sheet by 2:00; batch install of five adapters within 30 s on a typical connection; room proposal by 2:45.
- **Fallbacks.** An adapter that fails its health gate is listed as "could not start" with the reason and does not block the others. Nothing found: the sheet offers "add by scanning a code", "add by address" and "connect an account".

### 4.4 Stage 3 — 3:30–5:30 Auto-Adaptive Gorgeous Client (Zero Lovelace YAML)

**What the user experiences**

1. `3:30` The home screen is already built. A **Now** strip at the top holds three or four tiles chosen for this moment (evening: living-room lights, the front door, the thermostat). Below it, rooms as cards with live status pills: "Kitchen · 2 lights on · 21°".
2. `3:45` The user taps the kitchen light. The tile shows a pending ring at once, then settles to on when the light confirms. If it cannot be reached, the tile says so within the deadline instead of pretending.
3. `4:15` A small health badge reads "If Totem is off: 11 of 14 things still work by hand". Tapping it lists the three that would not and why.
4. `4:30` The user locks the phone, switches off Wi-Fi and reopens the app. It paints immediately from cache with "as of 20 s ago" on each tile, then freshens. The garage tile works from here.
5. `5:30` Opening the web client on a laptop shows the same home laid out for a larger screen. Nobody built a second layout.

**System choreography**

```text
client connects and declares itself:
  POST /v1/events   client.capabilities@1 {surface: phone|tablet|wall|watch|web|voice,
                                           renders: ["view.model@1", "tile@1", ...], always_on: bool}

view adapter holds the standing query:
  view.spec@1 {id: "home", include: {tier: primary, under: "/house/**"},
               group_by: room, rank: [active_alert, occupant_room, time_of_day_prior, recency],
               variants: [compact, expanded]}                                  (revisioned data, editable by intent)

view adapter composes per client and emits under the client's own subtree:
  view.model@1 {client, sections: [{title, pills: [...], tiles: [{thing_id, label, schema, value, quality,
                as_of, controls: [...]}]}], now: [...], health: {...}}         (retained)
  view.patch@1 {client, ops: [...]}                                            (latest, coalesced server-side)

client subscribes once:
  GET /v1/events?path_glob=/views/<client-id>/**                               (route delivery: latest)

control:
  POST /v1/requests   light.set.request@1 {target: thing_id, on: true}
                      correlation_id, deadline_ms: 3000, idempotency_key
  bus -> owner adapter -> request.accepted (caused_by the request)
  owner adapter -> light.state@1 {on: true}  quality: good  (caused_by the request)   => tile settles
  or bus -> request.rejected {reason: timeout|no_route|denied}                         => tile shows failure

context inputs the view adapter subscribes to (all ordinary events):
  presence.fused@1, alert.active@1, time.context@1 {part_of_day, is_workday}

fallback health:
  each adapter emits fallback@1 {thing_id, mode: manual_control|local_binding|cloud_only|none, note}
  view adapter folds these into view.model@1.health
```

**Contracts builders can rely on**

- **Cost follows the screen, not the house.** A phone receives a model for the tiles it shows and patches for those tiles only. Coalescing happens on the server; a burst of sensor updates becomes one patch.
- **Cold start.** The client stores the last `view.model@1` encrypted on the phone and paints it before any network activity. Targets: tappable within 200 ms of cold start on a three-year-old phone; reconciled with retained values within 1 s on cellular; a control tapped before reconciliation is queued as a request with its deadline. Each tile shows its `as_of` age until fresh, so a cached value is never passed off as live.
- **Honest controls.** Every control is a request event with a deadline. The four visible states are pending, accepted, done and failed with a reason. The reply the user sees comes from the confirmation event.
- **Version negotiation.** The bus does not route a presentation schema version the client did not declare. An out-of-date wall panel shows "this panel needs an update", never a blank or silently renamed page.
- **Crash-loop guard.** If a view fails to render twice, the client falls back to a built-in minimal view of rooms and tiles and reports `client.render_failed@1`. A saved location in the app can never trap the user on a broken screen.
- **Adapting without configuration.** Ranking inputs are events. An active alert promotes its tile to the top of **Now** and can open a reliable route to whoever is home. Changing behaviour is an edit to `view.spec@1` made by intent ("show energy when it spikes"), saved as a revision.
- **Third-party looks.** A community renderer registers for `tile@1` or a section type, runs sandboxed in the client and receives only the scoped view model. If it throws, the tile is drawn by the default renderer.

### 4.5 Stage 4 — 5:30–7:30 One-Tap Household, Spouse & Guest Onboarding

**What the user experiences**

1. `5:30` A prompt: "Who else lives here?" The owner taps **Add partner**, **Add child**, and **Add helper**.
2. `5:45` For the partner a QR appears. They scan it, their phone makes a passkey, and their app opens on the same home with their own **Now** strip.
3. `6:15` For the child the owner picks rooms (their bedroom, the living room). The summary is one sentence: "Can use lights and media in 2 rooms. Cannot unlock doors, open the garage, disarm the alarm or see cameras."
4. `6:45` For the cleaner the owner picks "Tuesdays 09:00–12:00", "front door and lights", and shares a link. No account and no app are needed at the other end.
5. `7:15` Each phone is asked once, in plain words, whether Totem may use it to tell if that person is home, with the choice "home and away only" or "not now". The owner's chip already reads "home (phone on Wi-Fi)".
6. `7:30` A "who can do what" grid shows people down the side and rooms across the top, and a live line: "3 people and 1 scheduled helper have access".

**System choreography**

```text
invite (owner's client):
  POST /v1/requests  invite.create.request@1
      {template: adult|child|guest|helper, paths: ["/house/living-room/**", ...],
       constraints: {not_before?, not_after?, weekly: [{day: tue, from: "09:00", to: "12:00"}]?, max_uses: 1}}
  policy adapter -> invite.created@1 {invite_id, capability_link}               (ephemeral: never stored, never to LLMs)

redeem (invitee's phone or browser):
  POST /v1/requests  invite.redeem.request@1 {invite_token, client_public_key, passkey_attestation?}
  policy adapter writes grants for the new principal:
      /people/p-02                         person
      /people/p-02/clients/c-01            client, at most a subset of the person's grants
  emits grant.issued@1 {principal, template, expires?}

what a child template compiles to (illustrative):
  allow  request  /house/bedroom-2/**, /house/living-room/**   schemas light.*, media.*
  deny   request  /**                                          schemas with safety_class = critical
  deny   receive  /**                                          schemas camera.*
what a helper template compiles to:
  allow  request  /house/hall/front-door   lock.request@1      window: tue 09:00-12:00
  allow  request  /house/**                light.*             window: tue 09:00-12:00
  deny   everything else

runtime:
  every request is checked by the bus against the grant table with the bus clock
  outside the window -> request.rejected {reason: denied, detail: outside_window}
  at not_after       -> grant.expired@1; open stream handles die with the grant epoch
  child asks to unlock -> effect ask -> approval event routed to an adult's client
      adult: POST /v1/approvals/{id} {decision: approve|deny}

presence:
  presence.observation@1 {person, source: client_on_lan|wifi_association|ble|geofence|door_event,
                          zone, accuracy_m?, confidence, source_time}
  presence adapter -> presence.fused@1 {person, zone: home|away|unknown, confidence, basis: [...], stale_after}
```

**Contracts builders can rely on**

- **Capability, not cosmetics.** A denied schema is denied on the bus. No client, renderer, browser console or voice satellite can route around it, because every event passes the same check (R-7).
- **Templates are data.** Adult, child, guest and helper are bundles the policy adapter ships; households can edit or add their own. Safety-critical means the schema's `safety_class`, so the core never learns what a lock is (R-9).
- **Guests carry a grant, not an account.** The link is a single-use capability. It can be revoked from the grid at any moment and expires by itself. A guest client never holds a house-wide credential.
- **Flows have their own grants.** When a household member presses a scene button, their request to run the flow is what is checked; the flow then acts under its own grant. Tightening a low-level schema later does not break a family button, which is exactly what happened to HA households in 2026.10.
- **Presence that admits ignorance.** Fusion uses hysteresis, dwell time and a per-source staleness deadline. When every source for a person is stale, the fused zone becomes `unknown`. Flows that arm, lock or open require a minimum confidence or a human confirmation. Precise coordinates stay inside the presence adapter if the household marks them ephemeral; everyone else sees home, away or unknown.
- **People, not phones.** Notifications, presence and grants attach to the person path. A reinstalled or replaced phone is a new client under the same person; nothing that referenced the person changes.
- **Budgets (targets).** Create an invite in under 15 s; redeem in under 30 s; revoke takes effect on the next event.
- **Fallbacks.** Invitee has no passkey-capable phone: the link opens the web client with the grant bound to that browser. Location declined: presence uses home-network signals only and says so in its basis.

### 4.6 Stage 5 — 7:30–10:00 Jarvis First Magic (Safe Proactive Intelligence)

**What the user experiences**

1. `7:30` A prompt: "Try asking for something." The user holds the microphone button on the phone, or types: "it's a bit dark in here".
2. `7:35` The living-room lamp comes up and a line appears: "Turned up the living room lamp. (You're in the living room.)" No phrase had to be learned.
3. `7:50` The user tries "unlock the front door". The reply: "That needs a confirmation", with a confirm button on the phone they are holding. Nothing moves until it is tapped.
4. `8:15` Jarvis shows three proposal cards, each with a preview:
   - "Tell whoever is home if the front door is left open for 5 minutes." *Simulated over a typical day: would have alerted once.*
   - "Send a weekly note when anything's battery is low." *3 things report battery now; none is low.*
   - "Turn everything off when the last person leaves, asking first." *Starts in shadow: it will show what it would have done for 7 days.*
5. `9:00` The user accepts two and taps "not now" on the third. The accepted flows appear with a "shadow" or "asks first" tag.
6. `9:20` The user taps the lamp tile, then **Why?** A short timeline: "On at 19:37 ← you asked by voice in the living room ← allowed by your owner access." 
7. `9:40` Last step: "Save your recovery kit." Save to the phone's password manager or print; then confirm three words from it. The card says what the kit restores and that Totem cannot recover it for you.
8. `10:00` Summary: "14 things, 5 rooms, 3 people, 2 new flows, reachable away from home, recovery kit saved."

**System choreography**

```text
utterance (phone mic or text; satellites use the same schemas later):
  utterance@1 {conversation_id, client, speaker: /people/p-01, text | audio_handle, room_hint}
      audio_handle is a short-lived stream capability delivered to the speech adapter only

voice flow (deadline_ms: 2500, reply.mode: speak|chime|silent):
  in parallel:
    fast-path intent adapter -> intent.matched@1 {selector@1, schema, args, confidence}   provenance: adapter
    agent adapter            -> action.proposed@1 {selector@1, schema, args, rationale}   provenance: llm_derived
  first valid result within the deadline commits; the other is cancelled
  nothing matched -> voice.unmatched@1 {text, candidates}   -> client offers "teach me this"

selector@1 {schemas: ["light.*"], under: "/house/living-room/**", exclude: [], scope: granted_to(speaker)}
  resolved on the bus against the SPEAKER's grants; the agent's own view is at most that set

policy on action.proposed@1:
  low-risk schema, grant allow        -> request event emitted on the speaker's behalf (caused_by the proposal)
  safety_class critical, grant ask    -> approval event to a trusted client of an adult
  chain includes external_untrusted   -> rejected for critical schemas, regardless of the model's output
  agent grant: rate limit, egress allowlist (the model host only), token budget
      context too large -> context.over_budget@1 {top_offenders}  (fail closed, no silent truncation)

reply:
  reply.say@1 {conversation_id, text}   built from the confirmation event, not from the model's expectation
  conversation is a thing: /conversations/<id>; turns are events; it follows the person between clients

starter proposals (minute 8, no history yet):
  agent matches signed starter-flow templates against the schemas present in the home
  runs each against a synthetic day generated from those schemas (or real history if bridged from HA)
  suggestion.proposed@1 {flow_draft, why, evidence: {basis: synthetic|historical, window, would_fire, misfires},
                         risk, default_mode: shadow|ask}
  accept -> POST /v1/approvals/{id} -> flow.revision@1 {flow_id, revision: 1, body, author, provenance: llm_derived}
         -> flow grant state: shadow (emits action.intent@1 only) or ask

trust ladder (per flow, widened only by a person):
  propose -> shadow -> ask -> allow          revocable at any step; critical schemas never reach allow implicitly

why:
  POST /v1/requests  why.query.request@1 {thing_id, at}
  causality adapter walks stored events by caused_by:
  why.answer@1 {chain: [{event_id, summary, source, provenance, quality, grant_decision?, flow_revision?}]}

recovery kit:
  backup adapter -> backup.manifest@1 {items: [mounts, grants, flow revisions, schema registry, radio maps,
                                               sealed secrets], hashes, verified_by_trial_restore: true}
  key custody: shown once, saved or printed, confirmed by re-entry -> backup.key_confirmed@1
```

**Contracts builders can rely on**

- **No sentence templates required.** The fast path resolves a selector plus a schema; the model handles the long tail. Both produce the same typed proposal, and both lose to the grant check.
- **Truthful replies.** The spoken or written reply is generated from what the owning adapter confirmed. "Done" is impossible if nothing happened.
- **Ask is real.** An `ask` is satisfied only by an approval event from a trusted client of a principal allowed to approve. Text produced by a model, a calendar entry or an advertised name can never satisfy it.
- **Previews are labelled.** In the first ten minutes there is no history, so previews say *simulated*. With bridged or accumulated history they say *from your last N days*. The evidence object is part of the proposal and is shown, not summarised away.
- **Proposals learn from people only.** Later habit proposals mine events with `human` provenance, so the agent does not reinforce its own flows.
- **Why works for everything.** Voice actions, flow actions, wall-switch presses and agent proposals all leave the same causal envelope, so one query answers all of them. With the storage adapter removed, the answer is "history is off" rather than a guess.
- **Budgets (targets).** First audible or visible effect within 1.5 s for fast-path requests on the phone; within 4 s when the model is needed, with a chime at 700 ms so silence never reads as failure; proposals shown within 20 s of asking for them.
- **Fallbacks.** No model configured or no internet: the fast path still works and proposals come from templates only, labelled as such. Speech recognition unavailable: text entry.

### 4.7 Schemas introduced by the first run

All are proposals for the schema catalog (RULES ladder rung 3); none adds a type to the core.

| Schema | Emitted by | Retention class | Notes |
| --- | --- | --- | --- |
| `system.boot@1`, `system.retention@1` | supervisor | retained | The honest statement of what is persisted |
| `adapter.lifecycle@1` | supervisor | retained | `starting, ready, slow, failed, installing, install_failed, rolled_back` |
| `claim.request@1`, `invite.created@1`, `invite.redeem.request@1` | client, policy adapter | ephemeral | Carry one-time secrets |
| `claim.completed@1`, `grant.issued@1`, `grant.expired@1` | policy adapter | stored | Audit trail of access |
| `link.state@1`, `link.key_rotated@1` | link adapters | retained | Per transport and per client |
| `discovery.seen@1` | discovery adapters | ephemeral by default | Provenance `external_untrusted` |
| `adapter.suggested@1`, `adapter.install.request@1` | registry adapter, client | stored | Includes requested grants |
| `auth.required@1`, `auth.completed@1` | cloud adapters, vault | stored | Never contain token material |
| `thing.announced@1`, `thing.mounted@1`, `thing.renamed@1`, `thing.replaced@1` | adapters, policy | stored | Identity history |
| `name.parts@1` | naming adapter | retained | Versioned presentation contract |
| `mount.proposed@1`, `suggestion.proposed@1`, `action.proposed@1` | agent adapter | stored | Provenance `llm_derived` where a model was involved |
| `client.capabilities@1`, `client.render_failed@1` | clients | retained / stored | Drives version negotiation |
| `view.spec@1`, `view.model@1`, `view.patch@1` | view adapter | stored / retained / ephemeral | Spec is revisioned; patches are not history |
| `fallback@1` | protocol adapters | retained | Feeds the house-without-the-brain sheet |
| `presence.observation@1`, `presence.fused@1` | presence sources, presence adapter | household choice / retained | Observations may be ephemeral |
| `notify.request@1`, `notify.delivery@1` | flows, notify adapter | stored | Delivery states are visible |
| `utterance@1`, `reply.say@1`, `intent.matched@1`, `voice.unmatched@1` | clients, voice adapters | household choice | Audio only as stream handles |
| `selector@1` | payload type | n/a | Shared by voice, flows and views |
| `flow.revision@1`, `flow.resume@1`, `action.intent@1`, `action.failed@1` | flow adapter | stored (commit store for waits) | Revisions are append-only |
| `route.health@1`, `route.degraded@1`, `thing.silent@1`, `anomaly.detected@1` | health and patterns adapters | retained / stored | Feed the digest |
| `why.query.request@1`, `why.answer@1` | client, causality adapter | ephemeral | Answers are derived |
| `backup.manifest@1`, `backup.key_confirmed@1`, `restore.progress@1` | backup adapter | stored | Progress is a cursor |
| `context.over_budget@1` | agent adapter | stored | Names the largest contributors |

### 4.8 First-run acceptance test

One scripted end-to-end test, run in CI against simulated hardware adapters and nightly against a reference lab, is the release gate for the P0 backlog:

1. Fresh install reaches `claim.completed@1` with zero typed characters other than the passkey prompt.
2. `link.state@1` shows LAN and relay up; killing the LAN path mid-request does not lose the request or reload the view.
3. Fourteen simulated things across five adapters are announced; after two approvals every thing has a `name.parts@1` label with no hardware identifier (regular-expression check against addresses, model codes and serial fragments) and a room mount.
4. Diagnostic-tier schemas are absent from `view.model@1` and from agent context.
5. A child principal's request on a critical schema is rejected from every client type; a helper's request succeeds inside the window and fails outside it.
6. Stopping every presence source turns the fused zone to `unknown` within the staleness deadline, and an arm-on-leave flow does not fire.
7. An utterance containing injected text from an `external_untrusted` source cannot produce a request on a critical schema.
8. Accepting a starter flow creates `flow.revision@1` in shadow mode, and no actuator request is emitted by it.
9. `why.query.request@1` on the voice-controlled lamp returns a chain that ends at the utterance and names the grant.
10. The recovery kit restores mounts, grants and flows into an empty bus and the trial-restore check passes.
11. Wall-clock time for the scripted run, excluding human think time, is under four minutes on the reference appliance class, leaving six for the human.

---

## 5. Concrete Engineering Backlog Ordered by User Impact

### 5.1 How to read the backlog

- **Priority.** **P0** is what the ten-minute first run and household acceptance cannot ship without. **P1** is reliability, debugging and zero-breakage operations. **P2** is proactivity, the polyglot kit and the registry flywheel.
- **User Impact Score** is the sum of the F × S scores of the top-20 pains an item materially removes. It is a planning aid for ordering, not a measurement. Long-tail pains are listed but not scored. Inside each priority, items are ordered by score; dependencies decide the actual build order.
- **Where things go (RULES.md ladder).** Almost everything is an adapter (rung 2) or a schema (rung 3). Items that change `totem-core` or a primitive are marked **needs decision record** and must land in `docs/decisions/` with both founders' sign-off before code merges.
- **Current state** refers to the first workspace as summarised in [research/SYNTHESIS.md](../SYNTHESIS.md) §4.12.
- **Proposed workspace members.** Existing: `crates/totem-core`, `crates/totem-protocol`, `crates/totem-server`. Proposed, to be reconciled with the crate graph in [architecture.md](./architecture.md) §6.2: `crates/totem-adapter-sdk`, `crates/totem-flow-sdk`, `crates/totem-client`, `crates/totem-cli`, `crates/totem-catalog`, `crates/totem-conformance`, one crate per in-box adapter under `adapters/` named `totem-adapter-<name>`, the reference app under `clients/app`, and `sdk/typescript`. Every adapter crate depends on the public adapter API only; CI rejects an edge from `totem-core` to any of them.

**Summary**

| ID | Title | Priority | Score | Pains |
| --- | --- | --- | --- | --- |
| TOT-001 | Bus-stamped event envelope v1 | P0 | 105 | P03, P10, P11, P12, P18 |
| TOT-002 | Request lifecycle and spooled reliable routes | P0 | 105 | P02, P07, P08, P11, P12 |
| TOT-003 | Isolated adapter host with progressive boot | P0 | 80 | P08, P09, P14, P15 |
| TOT-004 | Schema tiers, retention classes and write budgets | P0 | 80 | P05, P06, P16, P18 |
| TOT-005 | Default storage adapter, commit store and retention statement | P0 | 80 | P10, P12, P13, P16 |
| TOT-006 | Reference client: cache-first, honest controls | P0 | 65 | P02, P06, P08 |
| TOT-007 | Identity hardening: many mounts, aliases, explicit replacement | P0 | 65 | P04, P05, P17 |
| TOT-008 | Grant constraints, role templates and principal classes | P0 | 65 | P01, P15, P18 |
| TOT-009 | View adapter and presentation schemas | P0 | 65 | P02, P05, P06 |
| TOT-010 | Presence fusion adapter | P0 | 65 | P03, P07, P13 |
| TOT-011 | Naming adapter and rename impact preview | P0 | 61 | P04, P05, P19 |
| TOT-012 | Agent adapter v0: scoped context and two-phase actuation | P0 | 56 | P13, P18, P19 |
| TOT-013 | Link adapters: LAN and blind relay, QR claim | P0 | 45 | P02, P05 |
| TOT-014 | Discovery adapters and registry matching | P0 | 40 | P05, P15 |
| TOT-015 | Person-addressed notify adapter | P0 | 40 | P07, P11 |
| TOT-016 | Household invites and the access grid | P0 | 25 | P01 |
| TOT-017 | Upgrade preflight, channels and automatic rollback | P1 | 80 | P08, P09, P14, P15 |
| TOT-018 | Flow engine: revisions, durable waits, declared concurrency | P1 | 76 | P10, P11, P12, P20 |
| TOT-019 | Replay, dry-run and shadow mode | P1 | 76 | P09, P12, P13, P20 |
| TOT-020 | Causality adapter and `totem why` | P1 | 60 | P10, P11, P18 |
| TOT-021 | Route health, silent-thing detection and the house digest | P1 | 60 | P08, P11, P17 |
| TOT-022 | Vault and brokered sign-in with opaque handles | P1 | 60 | P05, P15, P18 |
| TOT-023 | Radio network-map portability and swap wizard | P1 | 45 | P04, P17 |
| TOT-024 | Recovery kit: verified export and resumable restore | P1 | 40 | P16, P17 |
| TOT-025 | Degraded-mode contract and local failsafes | P1 | 40 | P08, P17 |
| TOT-026 | Home Assistant bridge adapter (API mirror) | P1 | 40 | P05, P13 |
| TOT-027 | Registry: signing, conformance gate, computed badges | P2 | 60 | P09, P14, P15 |
| TOT-028 | Polyglot adapter kit, `totem dev` and typed renderer kit | P2 | 60 | P06, P14, P15 |
| TOT-029 | Patterns adapter and the trust ladder | P2 | 40 | P06, P13 |
| TOT-030 | Voice adapters: wake quality, arbitration, playback, conversations | P2 | 36 | P18, P19 |

TOT-016 scores lowest in P0 only because it removes a single pain; that pain is rank 1, and the item is a launch blocker.

### 5.2 P0 — Launch blockers: ten-minute magic and household acceptance

#### TOT-001: Bus-stamped event envelope v1

- **Priority & User Impact Score:** P0 · 105
- **Pain Points Obliterated:** P03, P10, P11, P12, P18
- **Target Crate / Component:** `crates/totem-core` (`event.rs`, `bus.rs`), `crates/totem-protocol` (wire envelope, generated OpenAPI). **Needs decision record.**
- **Concrete Specification & Acceptance Criteria:**
  - The envelope gains `source_time` (set by the emitter), `bus_time` and `(epoch, seq)` (set by the bus), and `quality: good|degraded|stale|unavailable|unknown`. Current state has one timestamp and no sequence or quality.
  - `trace_id`, `caused_by`, hop count and `provenance` are written by the bus from the emitting principal and the causing event; values supplied by the emitter are ignored. Current state lets the emitter set its own origin.
  - Provenance is inherited along `caused_by`: an event caused by anything `external_untrusted` is tainted for the rest of the chain.
  - A property test with forged `trace_id`, `caused_by`, hop count, provenance and `bus_time` proves the delivered envelope carries bus values only.
  - A subscriber filter can require a minimum quality; an event with `quality: unavailable` is never delivered as a value change to a route that requires `good`.
  - `seq` is strictly increasing per epoch across a 1,000,000-event soak; the OpenAPI staleness test passes with the new fields.
- **Dependencies:** none. Everything else builds on it.

#### TOT-002: Request lifecycle and spooled reliable routes

- **Priority & User Impact Score:** P0 · 105
- **Pain Points Obliterated:** P02, P07, P08, P11, P12
- **Target Crate / Component:** `crates/totem-core` (`route.rs`, `bus.rs`), `crates/totem-protocol`; spool contract implemented by the commit store in TOT-005. **Needs decision record.**
- **Concrete Specification & Acceptance Criteria:**
  - Requests gain lifecycle events `request.accepted`, `request.queued`, `request.progress` and a terminal settlement, all `caused_by` the request. Current state has a deadline and rejections only.
  - Bus-issued `request.rejected` reasons: `no_route`, `denied`, `timeout`, `rate_limited`, `loop_detected`, `unavailable_target`.
  - A route declares `delivery: latest|reliable`, an optional `retry_until_available` policy and a dead-letter target. A `reliable` route without a spool adapter is refused at creation with a clear error instead of silently running in memory.
  - Test: target adapter stopped, request with a 60 s deadline is queued, adapter returns at 20 s, the request is delivered exactly once per idempotency key and settles.
  - Test: deadline passes, exactly one dead-letter event is emitted carrying the original trace.
  - Test: process restart with three queued reliable deliveries; all three are redelivered after restart when the commit store is present.
- **Dependencies:** TOT-001; TOT-005 for durability.

#### TOT-003: Isolated adapter host with progressive boot

- **Priority & User Impact Score:** P0 · 80
- **Pain Points Obliterated:** P08, P09, P14, P15 (and L05, L07)
- **Target Crate / Component:** `crates/totem-server` (adapter host runtime, bootstrap), `crates/totem-core` (supervisor lifecycle events), new `crates/totem-adapter-sdk`.
- **Concrete Specification & Acceptance Criteria:**
  - Two execution modes behind one adapter contract: WASM component and confined process. Each adapter is a signed artifact carrying its own dependency closure and declared runtime; the host never resolves a shared package set. Current state is one in-process trait.
  - Manifest sandbox capabilities (egress hosts, radios, USB, mDNS, storage) are enforced by the host; an undeclared outbound connection fails and emits a denial event.
  - The HTTP API answers `GET /v1/health` before other adapters are ready and reports `adapters_ready: n/m`. Each adapter emits `adapter.lifecycle@1` with elapsed time; `slow` after its budget.
  - Test: an adapter that blocks forever in start-up does not delay another adapter's first event by more than 50 ms.
  - Test: two adapters pinning incompatible versions of the same library both start.
  - Test: kill an adapter process; the supervisor restarts it with backoff; retained values for its things remain readable throughout; no other adapter observes an error.
  - Install is a transaction: verify signature, start, pass a health gate, then mount; failure emits `install_failed` and leaves no partial state. The previous version stays installed for rollback.
  - Safe mode starts core, API and policy only, and is reachable from a local recovery action.
- **Dependencies:** TOT-001.

#### TOT-004: Schema tiers, retention classes and write budgets

- **Priority & User Impact Score:** P0 · 80
- **Pain Points Obliterated:** P05, P06, P16, P18
- **Target Crate / Component:** `crates/totem-core` (`schema.rs` registry metadata), `crates/totem-protocol`, `crates/totem-catalog` (schema catalog data).
- **Concrete Specification & Acceptance Criteria:**
  - Every schema declares `tier: primary|diagnostic|config`, `retention: ephemeral|retained|stored` and `safety_class`. Registration without them is rejected.
  - Default subscriptions for client and agent principals deliver `primary` only; diagnostic and config tiers need an explicit grant.
  - Ephemeral schemas are never delivered to storage-class or agent-class principals, including ones subscribed to everything.
  - A storage-class route can carry a write budget (events per second, bytes per day); exceeding it emits `storage.over_budget@1` naming the schema and thing, and sheds by policy instead of blocking the bus.
  - Test: a simulated thing announcing 120 schemas (6 primary) produces 6 tiles and 6 context entries.
  - Test: a chatty ephemeral schema at 50 Hz for 10 minutes causes zero storage writes.
- **Dependencies:** TOT-001.

#### TOT-005: Default storage adapter, commit store and retention statement

- **Priority & User Impact Score:** P0 · 80
- **Pain Points Obliterated:** P10, P12, P13, P16
- **Target Crate / Component:** new `adapters/storage-default` (`totem-adapter-storage-default`) and `adapters/commit-store` (`totem-adapter-commit-store`). No core change.
- **Concrete Specification & Acceptance Criteria:**
  - Storage adapter: append-only event segments, 10-day rolling retention by default, batched writes off the bus path, query by thing id, schema, time range and `trace_id`.
  - Commit store: synchronous, atomic storage for flow waits, reliable-route spools, the compiled grant table and adapter-owned durable state (cursors, radio maps).
  - At boot the supervisor emits `system.retention@1` describing exactly what is persisted. With both adapters removed, the profile is real-time only and says so.
  - CI job boots with neither adapter and proves flows run, retained schemas answer, and anything needing durability reports a clear degraded state instead of failing silently. The existing gate forbidding disk I/O in the core stays green.
  - Test: storage adapter killed mid-write; the bus keeps routing; on restart no committed segment is corrupt; a `history.gap@1` event marks the outage.
  - Test: write rate at 417 retained states changing once a minute (the average HA install's state count, used here only as a sizing reference) stays under a documented bytes-per-day figure on reference hardware.
- **Dependencies:** TOT-001, TOT-004.

#### TOT-006: Reference client: cache-first, honest controls

- **Priority & User Impact Score:** P0 · 65
- **Pain Points Obliterated:** P02, P06, P08
- **Target Crate / Component:** new `clients/app` (phone and web), new `crates/totem-client` (generated, transport-agnostic).
- **Concrete Specification & Acceptance Criteria:**
  - The client uses only generated API bindings; a boundary test fails the build if it links core or server code.
  - Cold start paints the last `view.model@1` from encrypted local storage before any network call. Targets measured in CI on a three-year-old phone class: tappable in 200 ms; reconciled in 1 s on a throttled cellular profile.
  - Every control is a request with a deadline and four visible states (pending, accepted, done, failed with reason).
  - Network change during a pending request does not reload the view or lose the request (scripted Wi-Fi-to-cellular test).
  - Crash-loop guard: two consecutive render failures fall back to the built-in minimal view and emit `client.render_failed@1`.
  - The client declares `client.capabilities@1`; when the server offers only a newer presentation major, it shows an update notice, never a blank screen.
  - Accessibility: all states distinguishable without colour; screen-reader labels on every tile.
- **Dependencies:** TOT-002, TOT-009, TOT-013.

#### TOT-007: Identity hardening: many mounts, aliases, explicit replacement

- **Priority & User Impact Score:** P0 · 65
- **Pain Points Obliterated:** P04, P05, P17 (and L06)
- **Target Crate / Component:** `crates/totem-core` (`path.rs`), `crates/totem-protocol`. **Needs decision record** (it narrows the workspace's current replacement behaviour).
- **Concrete Specification & Acceptance Criteria:**
  - One thing id may hold several mounts in different subtrees; removing one mount never affects another.
  - Rename and move keep the old path as an alias until explicitly released; alias resolution is logged.
  - Replacement is an explicit operation producing `thing.replaced@1 {old, new, schema_map}`. Routes, mounts and history links follow the new id; grants on schemas with a critical safety class are suspended and re-asked once. Without the operation, new hardware never inherits anything.
  - A path has one owner; taking over an owned subtree requires a `mount` grant and emits a visible diff event. A second adapter claiming the same subtree is rejected.
  - A `references` query returns every route, grant, flow and view that resolves a thing id, for the impact preview.
  - Property test: any sequence of rename, move, alias release and replace leaves every pre-existing route delivering to the intended thing or failing closed.
- **Dependencies:** TOT-001.

#### TOT-008: Grant constraints, role templates and principal classes

- **Priority & User Impact Score:** P0 · 65
- **Pain Points Obliterated:** P01, P15, P18
- **Target Crate / Component:** `crates/totem-core` (`grant.rs`), new `adapters/policy` (`totem-adapter-policy`), `crates/totem-catalog` (role templates as data). **Needs decision record** for new constraint kinds.
- **Concrete Specification & Acceptance Criteria:**
  - Grant constraints add `not_before`, `not_after`, weekly recurrence windows, `max_uses`, a minimum-confidence condition on a named retained schema, and a provenance condition (refuse chains containing `external_untrusted`).
  - Expiry and window edges are evaluated against the bus clock; expiry emits `grant.expired@1` and advances the grant epoch so open stream handles die.
  - Subscriber class (standard, storage, agent) is a property of the principal, not chosen per route.
  - Delegation is monotonic: a client principal can never hold more than its person; an adapter's child never more than its parent. Fuzz test over random delegation trees.
  - With the policy adapter stopped, the last compiled table is enforced and every `ask` fails closed.
  - Role templates (owner, adult, child, guest, helper) are catalog data referencing `safety_class`; the core contains no household or hardware words (existing lint).
  - Test matrix: child × critical schema × every client type is denied; helper inside window allowed, outside denied; guest link after `max_uses` denied.
  - Grant check adds no more than a documented bound to per-event latency at 10,000 grants (target to be set by measurement).
- **Dependencies:** TOT-001, TOT-004.

#### TOT-009: View adapter and presentation schemas

- **Priority & User Impact Score:** P0 · 65
- **Pain Points Obliterated:** P02, P05, P06 (and L04, L09)
- **Target Crate / Component:** new `adapters/view` (`totem-adapter-view`), schemas in `crates/totem-catalog`.
- **Concrete Specification & Acceptance Criteria:**
  - `view.spec@1` is a revisioned standing query (include, group, rank, variants). A default spec is generated when the first mounts are approved.
  - The adapter composes `view.model@1` per client from the things that client's principal may receive, and emits coalesced `view.patch@1` on a `latest` route.
  - A newly mounted primary-tier thing appears in the right room for every connected client within 1 s with no edit to any spec.
  - Patch volume is bounded by visible tiles: with 2,000 things and a 12-tile view, a 100-event burst on off-screen things produces zero patches for that client.
  - Ranking inputs are ordinary events (`presence.fused@1`, `alert.active@1`, `time.context@1`); removing the presence adapter degrades ranking, not rendering.
  - Removing the view adapter leaves the bus, flows and API fully functional (CI job).
- **Dependencies:** TOT-004, TOT-007, TOT-011.

#### TOT-010: Presence fusion adapter

- **Priority & User Impact Score:** P0 · 65
- **Pain Points Obliterated:** P03, P07, P13
- **Target Crate / Component:** new `adapters/presence` (`totem-adapter-presence`), schemas in `crates/totem-catalog`.
- **Concrete Specification & Acceptance Criteria:**
  - Consumes `presence.observation@1` from any source; emits retained `presence.fused@1` per person with zone, confidence, basis and `stale_after`.
  - Hysteresis and dwell time are configurable per household with safe defaults; every source has a staleness deadline.
  - Scenario tests from the field reports: phone stops reporting while the person drives away → fused zone is `unknown` within the deadline, never `home`; phone reconnects to Wi-Fi at the door → `home` with basis listed; stationary tablet associated with a person does not hold them at home.
  - Room occupancy is a separate derived schema with confidence; a headcount contradiction emits `anomaly.detected@1` and does not actuate.
  - A flow guarded by "confidence at least 0.8" does not arm an alarm on `unknown`.
  - Precise coordinates can be marked ephemeral; with that set, no storage or agent principal ever receives them (test via TOT-004 rules).
  - A "that was wrong" request writes a labelled correction event linked to the fused event.
- **Dependencies:** TOT-001, TOT-004, TOT-008.

#### TOT-011: Naming adapter and rename impact preview

- **Priority & User Impact Score:** P0 · 61
- **Pain Points Obliterated:** P04, P05, P19
- **Target Crate / Component:** new `adapters/naming` (`totem-adapter-naming`), schema `name.parts@1` in `crates/totem-catalog`.
- **Concrete Specification & Acceptance Criteria:**
  - Produces `name.parts@1 {label, room, function, aliases, confidence}` for every announced thing from function, room and catalog hints.
  - A regular-expression gate proves no label contains a radio address, model code or serial fragment across a corpus of 500 simulated announcements.
  - Advertised names are treated as `external_untrusted`: sanitised, length-limited, never interpreted.
  - Duplicate labels in one room are disambiguated deterministically; the same inputs always yield the same labels.
  - Old labels remain aliases; voice and search resolve them.
  - Presentation is versioned: a `name.parts@2` can coexist with `@1`, and a client that declared only `@1` keeps receiving `@1`.
  - Rename request returns an impact preview from the `references` query before commit.
- **Dependencies:** TOT-004, TOT-007.

#### TOT-012: Agent adapter v0: scoped context and two-phase actuation

- **Priority & User Impact Score:** P0 · 56
- **Pain Points Obliterated:** P13, P18, P19
- **Target Crate / Component:** new `adapters/agent` (`totem-adapter-agent`), schemas `selector@1`, `action.proposed@1`, `suggestion.proposed@1`, `mount.proposed@1` in `crates/totem-catalog`; starter-flow templates as catalog data.
- **Concrete Specification & Acceptance Criteria:**
  - The agent is a principal with path and schema grants, a rate limit, an egress allowlist naming only its model host, and a token budget.
  - Context is assembled per request from granted, primary-tier, non-ephemeral retained values; over budget fails closed with `context.over_budget@1` listing the largest contributors.
  - The agent never emits actuator requests directly: it emits `action.proposed@1`; the policy adapter converts it to a request, an approval or a rejection.
  - `selector@1` resolves against the speaker's grants; test with two similarly named lights in different rooms resolves by room context and reports ambiguity instead of guessing when context is absent.
  - Replies are generated from confirmation events. Test: owning adapter rejects the request → the reply reports failure.
  - Injection suite: text from calendar titles, advertised names and notification bodies (all `external_untrusted`) cannot yield a request on a critical schema in 1,000 adversarial prompts.
  - First-run proposals: batch `mount.proposed@1`, and two to three `suggestion.proposed@1` from templates matched to schemas present, each with an evidence object whose `basis` is `synthetic` or `historical`.
  - Works with the model unavailable: fast-path intents and template proposals still function.
- **Dependencies:** TOT-001, TOT-004, TOT-008, TOT-011; TOT-019 for previews.

#### TOT-013: Link adapters: LAN and blind relay, QR claim

- **Priority & User Impact Score:** P0 · 45
- **Pain Points Obliterated:** P02, P05
- **Target Crate / Component:** new `adapters/link-lan`, `adapters/link-relay`; session layer in `crates/totem-client`; a separately deployable relay service (ownership is founder decision 6).
- **Concrete Specification & Acceptance Criteria:**
  - Claim: QR carries a one-time token and the hub key fingerprint; `claim.request@1` is ephemeral; the first claimant becomes the root principal; a second claim attempt is refused until a local physical action reopens the window.
  - One logical session per client key across transports; the client races LAN and relay candidates in parallel and migrates without resubscribing.
  - The relay sees only ciphertext: a test relay that logs all traffic yields no plaintext event fields.
  - The relay adapter's manifest egress names the relay host only; any other connection attempt is denied by the host.
  - `link.state@1` reports transport and round-trip time per client; key rotation emits `link.key_rotated@1` well before any expiry.
  - Scripted test: phone leaves Wi-Fi mid-request → the request completes over relay within its deadline; view is not reloaded.
  - No inbound port is required on the home network for relay operation.
- **Dependencies:** TOT-003, TOT-008.

#### TOT-014: Discovery adapters and registry matching

- **Priority & User Impact Score:** P0 · 40
- **Pain Points Obliterated:** P05, P15 (and L01)
- **Target Crate / Component:** new `adapters/discovery-mdns`, `adapters/discovery-ssdp`, `adapters/discovery-ble`, `adapters/registry`; matcher data in `crates/totem-catalog`.
- **Concrete Specification & Acceptance Criteria:**
  - Each discovery adapter holds only the sandbox capability it needs (for example mDNS, no general LAN scanning) and emits `discovery.seen@1` with `external_untrusted` provenance.
  - The registry adapter matches sightings against signed matcher data and emits `adapter.suggested@1` including `discovers`, `auth`, `cost` and requested grants.
  - Parity test: a third-party adapter published with a matcher is suggested by the same code path as an in-box adapter; there is no branch on origin.
  - Sightings are ephemeral by default: zero storage writes for 10,000 sightings.
  - A malicious advertised name containing markup or prompt text is displayed inert and never reaches agent context.
  - First sighting appears within 5 s of adapter readiness in the simulated network.
- **Dependencies:** TOT-003, TOT-004.

#### TOT-015: Person-addressed notify adapter

- **Priority & User Impact Score:** P0 · 40
- **Pain Points Obliterated:** P07, P11
- **Target Crate / Component:** new `adapters/notify` (`totem-adapter-notify`), platform push bridges as child adapters, schemas in `crates/totem-catalog`.
- **Concrete Specification & Acceptance Criteria:**
  - `notify.request@1` targets a person path or a selector ("whoever is home"); the adapter resolves surfaces from that person's clients and fused presence.
  - Urgency classes map to delivery: urgent uses a reliable route with an acknowledgement deadline and an escalation list; informational uses `latest`.
  - Every attempt emits `notify.delivery@1`; an undelivered urgent message produces a dead letter and a household feed entry. A "sent 0, errors 0" outcome is unrepresentable (test: push bridge returns success but no receipt arrives → state becomes `failed` at the deadline).
  - Replacing a person's phone requires no change to any flow (test).
  - Rate limits are on the emitting flow's grant; a looping flow is throttled while a concurrent leak alert is delivered.
  - Quiet hours per person, bypassed by the urgent class.
- **Dependencies:** TOT-002, TOT-008, TOT-010.

#### TOT-016: Household invites and the access grid

- **Priority & User Impact Score:** P0 · 25 (rank-1 pain; launch blocker)
- **Pain Points Obliterated:** P01
- **Target Crate / Component:** `adapters/policy` (invite flow), `clients/app` (grid, invite screens).
- **Concrete Specification & Acceptance Criteria:**
  - `invite.create.request@1` with a template, paths and constraints returns a single-use capability link rendered as a QR; the link is ephemeral data.
  - Redeem creates a person and client principal with a passkey, or binds a guest grant to a browser with no account.
  - Usability targets, measured with five first-time users: create an invite in under 15 s; redeem in under 30 s.
  - The grid renders from `GET /v1/grants` only; revoking from the grid takes effect on the next event (test: in-flight stream handle is cut).
  - An `ask` raised by a child's request reaches an adult's client with approve and deny, and times out to deny.
  - A plain-language summary is generated for every grant bundle and matches the compiled grants (golden tests).
- **Dependencies:** TOT-006, TOT-008.

### 5.3 P1 — Reliability, debugging and zero-breakage operations

#### TOT-017: Upgrade preflight, channels and automatic rollback

- **Priority & User Impact Score:** P1 · 80
- **Pain Points Obliterated:** P08, P09, P14, P15
- **Target Crate / Component:** `crates/totem-server` (host update transaction), `adapters/registry`, `crates/totem-cli`.
- **Concrete Specification & Acceptance Criteria:**
  - Each adapter follows its own channel (`stable` or `eager`); the core has its own. A stable channel exists from the first public release.
  - Preflight replays the last N days of stored events through the candidate version in a sandbox and emits `update.preflight@1 {flows_changed, labels_changed, schemas_added, grants_widened}`.
  - An update that widens grants cannot auto-apply; it raises an `ask` showing only the difference.
  - After applying, a health window (default 10 minutes) watches error rate and dead letters; regression triggers automatic rollback and `adapter.lifecycle@1 {state: rolled_back}`.
  - A release publishes a machine-readable compatibility report; CI fails a release that changes a schema major without a translation adapter.
  - Test: candidate adapter that renames a field in an existing major is rejected by the conformance gate.
- **Dependencies:** TOT-003, TOT-005, TOT-019, TOT-027 for signatures.

#### TOT-018: Flow engine: revisions, durable waits, declared concurrency

- **Priority & User Impact Score:** P1 · 76
- **Pain Points Obliterated:** P10, P11, P12, P20 (and L08)
- **Target Crate / Component:** new `crates/totem-flow-sdk` (pure step function, no I/O), new `adapters/flow` (`totem-adapter-flow`). The stateless helper currently in the core crate moves out.
- **Concrete Specification & Acceptance Criteria:**
  - A flow definition is data; each save appends `flow.revision@1` with notes and author; nothing is overwritten; any revision can be restored.
  - A canonical text form round-trips losslessly, including notes (property test).
  - Waits are `flow.resume@1` records with `due_at` in the commit store. Test: restart during a 30-minute wait resumes on time with the original trace.
  - Triggers declare `requires.quality` (default `good`) and `on_degraded` (default `skip`). Test: adapter reconnect and process restart produce zero flow runs.
  - Concurrency is declared per flow (`ignore`, `restart`, `queue`, `parallel`) and shown in every client; instances of a parameterised flow may override it.
  - Steps declare `on_error`; a failed step emits `action.failed@1`; a `compensate` policy emits inverse intents under grant checks.
  - Parameterised flows: one revision, many instances with per-instance state in the commit store; a fork keeps a parent link.
  - Inputs and outputs are typed by schemas; a type mismatch is a save-time error, not a run-time surprise.
- **Dependencies:** TOT-001, TOT-002, TOT-005.

#### TOT-019: Replay, dry-run and shadow mode

- **Priority & User Impact Score:** P1 · 76
- **Pain Points Obliterated:** P09, P12, P13, P20
- **Target Crate / Component:** `adapters/flow`, `adapters/storage-default` (range read), `crates/totem-cli` (`totem replay`).
- **Concrete Specification & Acceptance Criteria:**
  - Replay runs a flow revision against a stored time range and emits `flow.replay.result@1` with predicted intents and a difference against what actually happened.
  - Shadow mode: the flow emits `action.intent@1` only; the bus refuses to route a shadow flow's intents to actuator-owning adapters (enforced by grant state, tested).
  - Trigger injection: a synthetic event of the right schema can be fed to one flow instance without touching the bus at large.
  - Synthetic-day generator: produces a plausible event script from the schemas present, for homes with no history; results are labelled `basis: synthetic`.
  - Determinism: replaying the same range twice yields byte-identical results.
  - Replay of 10 days for one flow completes in under 5 s on reference hardware (target).
- **Dependencies:** TOT-005, TOT-018.

#### TOT-020: Causality adapter and `totem why`

- **Priority & User Impact Score:** P1 · 60
- **Pain Points Obliterated:** P10, P11, P18
- **Target Crate / Component:** new `adapters/causality` (`totem-adapter-causality`), `crates/totem-cli`, client timeline component.
- **Concrete Specification & Acceptance Criteria:**
  - `why.query.request@1 {thing_id, at}` returns `why.answer@1` with the causal chain: events, sources, provenance, quality, grant decisions and flow revisions.
  - Works across adapters, flows, voice and agent proposals with one query (end-to-end test over a five-hop chain).
  - Outside causes are attributed as far as the owning adapter can: a radio group action is reported as such, never as "no cause".
  - The caller only sees chain elements they hold receive grants for; redacted hops are shown as redacted.
  - Text rendering is a compact tree, colour-independent, usable from the CLI and by the agent.
  - With storage removed, the answer is an explicit "history is off".
  - p95 under 300 ms for a chain of 20 events on reference hardware (target).
- **Dependencies:** TOT-001, TOT-005.

#### TOT-021: Route health, silent-thing detection and the house digest

- **Priority & User Impact Score:** P1 · 60
- **Pain Points Obliterated:** P08, P11, P17
- **Target Crate / Component:** `crates/totem-core` (per-route counters exposed as events), new `adapters/health` (`totem-adapter-health`).
- **Concrete Specification & Acceptance Criteria:**
  - Every route exposes `route.health@1 {last_success, error_rate, lag, dead_letters}` as a retained event.
  - The health adapter emits `route.degraded@1` after N consecutive failures and `thing.silent@1` when a thing misses its expected reporting interval (declared by its adapter or learned).
  - One subscription gives a household every failure; no log scraping. A notifier that fails does not trigger itself (hop-count test).
  - Weekly digest flow ships in the box: failed flows, silent things, low batteries, storage headroom, adapters awaiting update.
  - Start-up, event rate, error count and restart count per adapter are events, so "which adapter is slow" is a query.
- **Dependencies:** TOT-001, TOT-002, TOT-015.

#### TOT-022: Vault and brokered sign-in with opaque handles

- **Priority & User Impact Score:** P1 · 60
- **Pain Points Obliterated:** P05, P15, P18
- **Target Crate / Component:** new `adapters/vault`, `adapters/auth-broker` (always separate processes), egress injection in `crates/totem-server` host.
- **Concrete Specification & Acceptance Criteria:**
  - Adapters reference secrets as handles; the host injects short-lived credentials at the egress boundary for manifest-listed hosts only, strips them on cross-host redirects and redacts them from responses and errors.
  - Brokered sign-in completes a vendor OAuth flow with no user-created developer project where the vendor permits it; listings state plainly when a vendor requires a paid plan.
  - Direct-secret mode is allowed only for adapters with no internet egress, is flagged at install and in the capability diff.
  - A build check fails if any type holding secret bytes is linked into the core binary.
  - Test: a compromised cloud adapter attempting to send its token to an unlisted host is denied and the event is logged; no token appears in any event, log or crash report.
  - Refresh failures emit `auth.required@1` with a one-tap re-sign-in, never a silent stop.
- **Dependencies:** TOT-003.

#### TOT-023: Radio network-map portability and swap wizard

- **Priority & User Impact Score:** P1 · 45
- **Pain Points Obliterated:** P04, P17
- **Target Crate / Component:** new `adapters/zigbee`, `adapters/zwave`, `adapters/matter` (hosting permissively licensed protocol stacks as sidecars, per summary point 7 of research/SYNTHESIS.md), schemas `radio.map@1`, `commission.state@1`.
- **Concrete Specification & Acceptance Criteria:**
  - Each radio adapter keeps a versioned map from radio address to thing id in the commit store and exports it in the recovery kit.
  - Coordinator or controller swap: the wizard validates the map against the new radio before writing anything, restores what the protocol allows, and lists the remainder in a suggested re-join order with live progress.
  - After any swap, names, rooms, flows, grants and history are unchanged for every thing that rejoins (test with a simulated 120-node mesh).
  - A thing that has not rejoined shows as "not currently attached", and routes to it dead-letter instead of pretending.
  - Commissioning is a state machine exposed as `commission.state@1` with human-readable next actions for each failure state.
  - Radio firmware updates are staged with backup-first and automatic rollback; no destructive option is exposed without a plain description of what it disables.
  - A network preflight flow checks multicast and IPv6 reachability before commissioning.
- **Dependencies:** TOT-003, TOT-005, TOT-007.

#### TOT-024: Recovery kit: verified export and resumable restore

- **Priority & User Impact Score:** P1 · 40
- **Pain Points Obliterated:** P16, P17
- **Target Crate / Component:** new `adapters/backup` (`totem-adapter-backup`), `crates/totem-cli`.
- **Concrete Specification & Acceptance Criteria:**
  - Configuration export contains mounts, grants, flow revisions, schema registry, radio maps and sealed secrets, with a manifest of content hashes; target size under 10 MB for a 200-thing home.
  - Every export is verified by a trial restore into a throwaway bus before it is reported as good; `backup.manifest@1` records the result.
  - Key custody is a ceremony: shown once, saved or printed, confirmed by re-entry; the UI states that the key cannot be recovered. No key is ever generated silently.
  - Restore emits `restore.progress@1 {step, of, percent}` and is resumable after interruption; closing the client does not affect it.
  - A single item can be inspected or restored (one flow, one room) without restoring everything.
  - History segments are a separate, optional artifact; losing them does not block configuration restore.
  - Hardware-independent: an export from one machine restores on a different architecture.
- **Dependencies:** TOT-005, TOT-022, TOT-023.

#### TOT-025: Degraded-mode contract and local failsafes

- **Priority & User Impact Score:** P1 · 40
- **Pain Points Obliterated:** P08, P17
- **Target Crate / Component:** schema `fallback@1` in `crates/totem-catalog`; radio and protocol adapters; `clients/app` (badge and printable sheet).
- **Concrete Specification & Acceptance Criteria:**
  - Every protocol adapter reports `fallback@1` per thing: `manual_control`, `local_binding`, `cloud_only` or `none`.
  - The client shows a house-level badge and generates a one-page "house without the brain" sheet listing how each room works by hand.
  - Radio adapters can install local bindings (for example a wall button bound directly to its light) as part of a flow's declared failsafe; the binding state is observable.
  - Test: stop the whole process; every thing reported as `local_binding` in a simulated mesh still responds to its bound control.
  - Onboarding warns, without blocking, when a newly added thing has `none` and controls something safety-relevant.
- **Dependencies:** TOT-009, TOT-023.

#### TOT-026: Home Assistant bridge adapter (API mirror)

- **Priority & User Impact Score:** P1 · 40
- **Pain Points Obliterated:** P05, P13
- **Target Crate / Component:** new `adapters/bridge-ha` (`totem-adapter-bridge-ha`). Clean room: talks to a running instance over its documented WebSocket and REST APIs; contains no HA code.
- **Concrete Specification & Acceptance Criteria:**
  - Connects with a user-approved access token held as a vault handle; egress limited to the HA host.
  - Mirrors HA entities as things with schemas, carrying over names and areas as `name.parts@1` and mount proposals; marks them as bridged.
  - Maps HA's `unavailable` and `unknown` to event quality, never to values.
  - Commands are requests translated to HA service calls with the lifecycle from TOT-002.
  - Optional history import for replay previews, labelled `basis: historical`.
  - Removing the bridge removes its subtree and nothing else.
  - Test against a containerised HA: 200 entities mirrored in under 60 s; a rename on the Totem side changes nothing in HA and breaks nothing in Totem.
- **Dependencies:** TOT-003, TOT-007, TOT-011, TOT-022.

### 5.4 P2 — Jarvis proactivity, polyglot kit and registry flywheel

#### TOT-027: Registry: signing, conformance gate, computed badges

- **Priority & User Impact Score:** P2 · 60
- **Pain Points Obliterated:** P09, P14, P15 (and L01, L02, L06)
- **Target Crate / Component:** new `crates/totem-conformance`, `crates/totem-catalog`, `adapters/registry`, a registry service (operator is founder decision 7).
- **Concrete Specification & Acceptance Criteria:**
  - Publishing is self-serve: push a signed artifact with a manifest; the machine gate runs schema validity, grant least-privilege checks, egress declaration, fault-injection behaviour and discovery claims.
  - Human review is triggered only by manifests requesting capabilities on a published dangerous list; criteria and an appeal path (re-run the gate) are public.
  - Listings show facts: signer, last conformance pass, requested grants in plain language, declared hosts, and (opt-in telemetry) observed error and dead-letter rates. No star counts as a trust signal.
  - Adapter identity is a registry-issued namespaced id; a collision is rejected at publish time.
  - A critical-revocation list can disable an artifact; revocation is an event the household sees with a reason, and it never deletes household data.
  - The capability-diff gate from RULES.md runs on every update.
  - No "verified" runtime: a verified adapter runs under the same host and grants as any other (test asserts identical sandbox configuration).
- **Dependencies:** TOT-003, TOT-014, TOT-017.

#### TOT-028: Polyglot adapter kit, `totem dev` and typed renderer kit

- **Priority & User Impact Score:** P2 · 60
- **Pain Points Obliterated:** P06, P14, P15 (and L03, L04, L05)
- **Target Crate / Component:** `crates/totem-adapter-sdk` (Rust), new `sdk/typescript`, `crates/totem-cli` (`totem adapter new`, `totem dev`), renderer kit under `sdk/typescript`.
- **Concrete Specification & Acceptance Criteria:**
  - `totem adapter new` scaffolds a manifest, schemas, grant stubs and a passing contract test in Rust and TypeScript; CI builds both templates on every commit so the first step never rots.
  - `totem dev` runs a local bus, the adapter under development and a replay of recorded events; saving a file hot-swaps the adapter instance behind its routes. Target: under 1 s from save to first event, measured in CI.
  - A second-language "hello adapter" (not Rust) ships and passes conformance, proving the contract is language-neutral.
  - Types for every catalog schema are generated for both languages; CI fails when generated output is stale.
  - Renderer kit: a community renderer registers for a presentation schema, runs sandboxed in the client and receives a typed scoped model; a throwing renderer falls back to the default tile (test).
  - Authors can fetch a redacted trace for a failing run with the household's consent, instead of asking users for logs.
- **Dependencies:** TOT-003, TOT-009, TOT-019.

#### TOT-029: Patterns adapter and the trust ladder

- **Priority & User Impact Score:** P2 · 40
- **Pain Points Obliterated:** P06, P13
- **Target Crate / Component:** new `adapters/patterns` (`totem-adapter-patterns`); a "habits" storage profile in `adapters/storage-default`.
- **Concrete Specification & Acceptance Criteria:**
  - Mines stored events with `human` provenance only; a test home whose lights are driven entirely by flows yields zero habit proposals.
  - Each `suggestion.proposed@1` carries the pattern, evidence window, a backtest (would-have-fired count and misfires) and a draft flow.
  - Never proposes flows on critical-safety schemas unless the household opts in per schema.
  - Trust ladder state is per flow and stored as grant state: `shadow` → `ask` → `allow`; only a human approval widens it; "never" suppresses that proposal class.
  - Anomaly detection emits `anomaly.detected@1` with severity and evidence for a starter set (door or window open unusually long, appliance left on, battery trending to empty, thing silent).
  - View ranking can consume habit priors, so the **Now** strip improves without configuration.
  - The habits profile states its retention and disk cost before it is enabled; disabling it deletes the extra history.
  - Precision target on a labelled synthetic corpus: at least 9 in 10 proposals judged useful; misses are tracked from "not now" and "never" responses.
- **Dependencies:** TOT-005, TOT-012, TOT-019.

#### TOT-030: Voice adapters: wake quality, arbitration, playback, conversations

- **Priority & User Impact Score:** P2 · 36
- **Pain Points Obliterated:** P18, P19 (and L10)
- **Target Crate / Component:** new `adapters/voice-satellite`, `adapters/voice-arbitration`, `adapters/voice-stt`, `adapters/voice-tts`, `adapters/intent-fast`; schemas in `crates/totem-catalog`.
- **Concrete Specification & Acceptance Criteria:**
  - Satellite manifests declare audio capability (echo cancellation, microphone count, speaker class, playback-state events) and wake engine.
  - `wake.detected@1` carries confidence, level and signal-to-noise. The arbitration adapter holds a configurable window (default 150 ms) and picks by declared policy; test with three simulated satellites and jittered arrival picks the loudest, not the first.
  - If the winner returns empty recognition, the runner-up is tried under the same trace (test).
  - Output adapters emit `playback.completed@1` after the buffer drains; microphone re-arming waits for it unless a wake word interrupts. Test: fast speech synthesis does not cause self-capture.
  - The voice flow carries `deadline_ms`; fast path and model run in parallel; an acknowledgement chime is an explicit `ack@1` with `reply.mode` chosen per flow.
  - Conversations and timers are things on the bus; a conversation follows the person across satellites and the phone; retention is a storage setting, not a constant.
  - A per-person wake success report is derived from events, with consent, so a household can see who is being heard poorly.
  - No built-in intent is privileged: the fast-path grammar is replaceable data, and conflicts between intent adapters are resolved by declared priority and logged in the trace.
- **Dependencies:** TOT-002, TOT-008, TOT-012.

### 5.5 Suggested build order

Dependencies give four waves. Nothing in a later wave is needed to demonstrate the wave before it.

| Wave | Items | Demonstrates |
| --- | --- | --- |
| 1. Spine | TOT-001, TOT-002, TOT-003, TOT-004, TOT-007, TOT-008 | Forged-causality fuzz passes; an isolated adapter crashes without collateral; a time-windowed grant expires on the bus |
| 2. First run | TOT-005, TOT-011, TOT-009, TOT-013, TOT-014, TOT-006, TOT-016, TOT-010, TOT-015, TOT-012 | The section 4.8 acceptance script end to end |
| 3. Trust in operation | TOT-018, TOT-019, TOT-020, TOT-021, TOT-022, TOT-017, TOT-024, TOT-023, TOT-025, TOT-026 | An update previewed and rolled back; a radio swap without renaming anything; "why" across five hops |
| 4. Flywheel | TOT-027, TOT-028, TOT-029, TOT-030 | A third-party adapter in a second language published, discovered and installed safely; a habit proposal with evidence |

---

## 6. Verified Primary Sources

Every URL below was retrieved by one of the six research tracks or by [topic 26](../topics/26-ha-pain-points.md) on or before 2026-12-01. Nothing was added here. Each URL is listed once, under the track that relies on it most. Counts in the notes are as read at retrieval and will drift. Notes:

- Reddit could not be retrieved by any track, so no Reddit thread is cited.
- One voice-track source was left out because its URL path trips this repository's local-path lint (section 2.5, row 19).
- One forum thread appears in the voice report with two slug spellings; the spelling from that report's verified-URL list is used.
- Topic 26 lists 50 sources; only the ones this document leans on are repeated in 6.1.
- **Link re-check (2026-12-01).** Every URL below was requested once more while writing; see section 2.5, row 20. URLs are kept exactly as recorded even where the site now redirects. Three `home-assistant/addons` issue links point at a repository since renamed to `home-assistant/apps`; the issue numbers and titles are unchanged, but the old path intermittently answers "not found" instead of redirecting.

### 6.1 Baseline and cross-track

- https://analytics.home-assistant.io/current_data.json — opt-in analytics: 749,225 installations, recorder engines, install methods
- https://analytics.home-assistant.io/custom_integrations.json — 7,489 custom integration domains; HACS on 23.3% of reporting installs
- https://www.openhomefoundation.org/blog/the-first-of-many-our-2025-annual-report/ — foundation's claim of more than two million installations
- https://www.home-assistant.io/blog/categories/release-notes/ — release-note index used to count 243 backward-incompatible changes
- https://contributors.home-assistant.io/releases/how-it-works/ — monthly release cadence
- https://www.home-assistant.io/blog/2026/11/04/release-202611/ — 2026.11: Marketplace, composed entity names, automatic sections, 45 breaking changes
- https://www.home-assistant.io/blog/2026/10/07/release-202610/ — 2026.10 release (22 breaking changes)
- https://www.home-assistant.io/blog/2026/03/04/release-20263/ — 2026.3 ships on Python 3.14
- https://www.home-assistant.io/integrations/data.json — catalogue data: 379 of 1,453 integrations hold a quality tier
- https://contributors.home-assistant.io/architecture/core/startup/ — staged start-up and stage time limits
- https://contributors.home-assistant.io/core/internals/blocking-operations/ — a blocking call stalls the event loop
- https://contributors.home-assistant.io/core/integrations/manifest/ — exact requirement pins; failed install means the integration does not load
- https://contributors.home-assistant.io/marketplace/how-it-works/ — Marketplace catalog and critical list
- https://community.home-assistant.io/t/home-assistant-core-2026-10-0-2026-10-2-severe-bootstrap-timeouts-115-automations-unavailable-integrations-failing-possible-automatic-rollback-to-2026-9-4/1029277 — 115 automations unavailable after a start-up timeout (one report)
- https://community.home-assistant.io/t/running-with-very-large-databases/953475 — 80 GB database report
- https://community.home-assistant.io/t/wth-48-releases-a-year-a-plea-for-update-profiles/1031101 — request for update profiles
- https://community.home-assistant.io/t/wth-please-continue-yaml-support/1035166 — request to keep text configuration
- https://community.home-assistant.io/t/is-there-a-way-to-combine-ui-editing-with-split-automation-yaml-files/1027274 — split files not editable in the UI
- https://community.home-assistant.io/t/home-assistant-2026-11-broke-both-naming-and-automations-related-to-tp-link-tapo-cameras/1033423 — 2026.11 naming change breaking camera automations
- https://www.home-assistant.io/blog/2026/10/29/what-the-heck-2026-everyone-at-home-gets-a-say/ — WTH 2026 framing: it should work for everyone who lives in the home
- https://www.home-assistant.io/blog/2024/11/30/the-month-of-what-the-heck/ — WTH 2024 launch; votes are signals, not guarantees
- https://www.home-assistant.io/what-the-heck/ — WTH 2026 process and leaderboard
- https://community.home-assistant.io/c/month-of-what-the-heck/64/l/latest?order=votes — WTH category sorted by votes
- https://community.home-assistant.io/c/month-of-what-the-heck/64 — WTH category index

### 6.2 Household acceptance and mobile (WAF)

- https://community.home-assistant.io/t/rbac-role-based-access-control-users-groups-rights/467158 — 1,540 votes, 48,360 views, 285 posts
- https://community.home-assistant.io/t/wth-no-access-control/802297 — 905 votes; children, guests, browser-tools quotes
- https://community.home-assistant.io/t/wth-cant-i-control-what-other-users-can-access-rbac/1030886 — 633 votes; "touches every piece of code" reply
- https://community.home-assistant.io/t/home-assistant-2026-10-mqtt-permission-changes-are-breaking-non-admin-dashboards-this-is-unacceptable/1030795 — tightening broke household dashboards
- https://community.home-assistant.io/t/wth-is-there-no-guest-visitor-function/467351 — 79 votes; Airbnb guest access
- https://community.home-assistant.io/t/how-do-i-give-temporary-access-to-a-house-sitter/1020239 — owner gives up on sitter access
- https://community.home-assistant.io/t/a-simpler-way-for-guest-mode/225170 — long-running guest-mode workaround thread
- https://community.home-assistant.io/t/set-user-permissions-on-all-dashboards/331905 — dashboard visibility request
- https://community.home-assistant.io/t/wth-is-transitioning-from-internal-to-external-in-the-app-rocky/1030937 — 67 votes; garage-door reload stories
- https://github.com/home-assistant/iOS/issues/5480 — open; permanent blank screen from a malformed saved path
- https://github.com/home-assistant/iOS/issues/5542 — open; reconnect and subscription races, about 3,200 states
- https://github.com/home-assistant/iOS/issues/3476 — open since 2025; no internal-to-external switch; 9 min 7 s silence measured
- https://github.com/home-assistant/iOS/issues/4419 — local Wi-Fi connects only sporadically
- https://github.com/home-assistant/frontend/issues/51365 — older tablets left with a white screen after 2026.4
- https://github.com/home-assistant/frontend/issues/20728 — 15–20 s button latency on recent iPhones
- https://community.home-assistant.io/t/lovelace-dashboard-slow-to-load-on-mobile-but-fast-on-computer/581929 — about 20 s render on a high-end phone (2026 comment)
- https://community.home-assistant.io/t/overview-dashboard-extremely-slow-on-mobile-app-browser/720989 — blank while scrolling
- https://community.home-assistant.io/t/dashboards-wtf/968644 — partner refuses the dashboard; radio-remote fallback
- https://community.home-assistant.io/t/wth-cant-we-have-better-dashboard-navigation-options-especially-on-mobile/1031956 — mobile navigation limits
- https://www.home-assistant.io/blog/2026/02/04/release-20262/ — 2026.2: new default dashboard; add-ons renamed apps
- https://community.home-assistant.io/t/remote-access-2025/798472 — drove away, nothing armed for ten minutes
- https://github.com/home-assistant/android/issues/6199 — open; location produces no fixes
- https://github.com/home-assistant/android/issues/979 — open since 2020; background dashboard traffic
- https://github.com/home-assistant/iOS/issues/4704 — closed; server tracker stale while the phone is right
- https://github.com/home-assistant/iOS/issues/2602 — closed; location not changing, 121 comments
- https://community.home-assistant.io/t/ha-geo-location-tracking-is-not-working/913739 — person always home
- https://community.home-assistant.io/t/device-tracker-changes-in-2027-5-what-to-do/1009691 — 81 posts; tracker service removal
- https://community.home-assistant.io/t/wth-doesnt-ha-use-total-home-headcount-and-people-tracking-to-sanity-check-room-presence/1031396 — the "Home Annoyance" post
- https://community.home-assistant.io/t/wth-do-not-all-integrations-support-intermittent-presence/1031144 — presence model gaps
- https://community.home-assistant.io/t/wth-area-based-presence-handled-by-ha-for-nice-dashbord-and-easy-automation/808029 — area presence as a first-class idea
- https://community.home-assistant.io/t/wth-notifying-people-is-hard/1030879 — 463 votes; notify people, not devices
- https://github.com/home-assistant/iOS/issues/5790 — open; push silently fails
- https://github.com/home-assistant/iOS/issues/4304 — open; clearing a notification fails
- https://companion.home-assistant.io/docs/troubleshooting/faqs/ — 500 notifications per target per day
- https://contributors.home-assistant.io/companion/mobile-app-api/notifications/ — delivery paths, acknowledgement timeout, rate-limit semantics
- https://community.home-assistant.io/t/ios-notifications-are-flaky-while-off-network/695356 — flaky delivery away from home
- https://community.home-assistant.io/t/what-happens-if-i-die/1028411 — hub off, voice assistant loses everything
- https://community.home-assistant.io/t/wth-do-we-still-need-to-restart-ha-that-often/1031065 — 228 votes
- https://community.home-assistant.io/t/wth-actions-should-wait-until-the-device-is-available/1031224 — retry-until-available request
- https://community.home-assistant.io/t/wth-does-ha-not-have-a-long-term-stable-release/1031323 — closed as duplicate of the update-profiles request
- https://github.com/home-assistant/core/issues/188626 — open; update to 2026.10.4 fails
- https://community.home-assistant.io/t/wth-community-homeassistant-io-being-abused-as-a-proxy-for-being-connected-to-the-internet/1033190 — updates blocked when one site is unreachable
- https://community.home-assistant.io/t/wth-does-the-android-app-error-about-certificates/1030998 — certificate error confusion (1 vote; illustrative only)
- https://community.home-assistant.io/t/wth-are-you-forcing-naming-schemes-on-us/1031048 — 151 votes, 208 posts; 2026.11 naming

### 6.3 Upgrades, breakage and operations (OPS)

- https://www.home-assistant.io/blog/2025/11/05/release-202511/ — example of per-integration breaking changes
- https://www.home-assistant.io/blog/2025/12/03/release-202512/ — two install methods and 32-bit removed
- https://www.home-assistant.io/blog/2025/05/22/deprecating-core-and-supervised-installation-methods-and-32-bit-systems/ — deprecation announcement
- https://community.home-assistant.io/t/2026-2-home-sweet-overview/982992/ — 92- and 57-like pushback posts
- https://github.com/home-assistant/core/issues/162432 — "add-ons disappeared" after the rename
- https://frenck.dev/renaming-home-assistant-add-ons-to-apps/ — rationale for the rename
- https://www.hacs.xyz/docs/marketplace/ — HACS-to-Marketplace migration matrix
- https://frenck.dev/hacs-is-now-the-home-assistant-marketplace/ — HACS cannot be installed on 2026.11 and later
- https://community.home-assistant.io/t/wth-is-ha-community-not-better-involved-in-forward-plans-before-too-late/1035824 — "surprise — even shock"
- https://community.home-assistant.io/t/wth-improve-feedback-when-checking-for-updates/1032513 — opaque update check
- https://github.com/home-assistant/core/pull/153939 — Python 3.14 support; some integrations initially unsupported
- https://github.com/home-assistant/core/issues/166255 — custom requirements not installed on 2026.3
- https://github.com/blakeblackshear/frigate-hass-integration/issues/1082 — interpreter upper bound blocks loading
- https://github.com/home-assistant/core/issues/178314 — file-I/O library race breaking integrations
- https://github.com/alandtse/alexa_media_player/issues/3617 — shared-environment pin conflict post-mortem
- https://github.com/home-assistant/core/issues/149288 — six community integrations dead after 2025.7.3
- https://community.home-assistant.io/t/hacs-fails-to-load-since-upgrade/907099 — store fails after core bump
- https://community.home-assistant.io/t/frontend-dashboard-not-visible-anymore-in-companion-app/822580 — dashboard gone with the store disabled
- https://github.com/hacs/integration/issues/4325 — store failed to set up on 2025.1
- https://github.com/hacs/integration/issues/4924 — same class on 2025.12
- https://github.com/signalkraft/mypyllant-component/issues/320 — validation-library conflict on 2025.5
- https://www.home-assistant.io/blog/2025/01/03/release-20251/ — encrypted backups by default
- https://community.home-assistant.io/t/2025-1-backing-up-into-2025/821339 — main backup backlash thread
- https://community.home-assistant.io/t/decryption-tool-for-backups-and-option-to-not-encrypt-backups/821719 — unreadable archives
- https://community.home-assistant.io/t/backup-password/838381 — key nobody chose
- https://community.home-assistant.io/t/new-backups-dont-work-since-they-changed-with-2025-1-1/827550 — 30–40 attempts, 3 successes
- https://community.home-assistant.io/t/automatic-backups-having-problems/830253 — slow, large backups
- https://community.home-assistant.io/t/wth-does-restoring-a-full-backup-take-soooooooooo-long/805332 — 5- and 6-hour restores
- https://community.home-assistant.io/t/wth-is-there-no-progress-indication-when-restoring-a-backup/802454 — no restore progress
- https://github.com/home-assistant/core/issues/138511 — restore fails with an unknown error
- https://pub.jamesog.net/3lysnfelse22w — 25 GB database, 1 h 45 min backups
- https://www.nabucasa.com/news/2026-01-06-product-update/ — 5 GB cloud storage, latest backup only
- https://www.nabucasa.com/link/ — subscription features
- https://www.home-assistant.io/integrations/recorder/ — commit interval, SD-card warning, free-space requirement
- https://www.home-assistant.io/more-info/free-space/ — official storage clean-up procedure
- https://community.home-assistant.io/t/sqlite-db-issues-heavy-disk-i-o-since-upgrade-to-2024-8-1/758917 — 50 to 69.9 GB, about 5.7 TB read
- https://community.home-assistant.io/t/psa-2024-7-recorder-problems/746428 — 2024.7 recorder regressions
- https://community.home-assistant.io/t/sqlite-database-reconstruction-recorder-purge-not-working/757164 — weeks of manual repair
- https://community.home-assistant.io/t/bricked-sd-card-after-power-outage/865627 — five-second outage bricks a card
- https://edvoncken.net/2025/01/reduce-homeassistant-database/ — 7 GB database, exclusion advice
- https://www.zigbee2mqtt.io/guide/installation/20_zigbee2mqtt-fails-to-start_crashes-runtime.html — changing network identifiers forces re-pairing
- https://community.home-assistant.io/t/broken-zigbee2mqtt-need-help-understanding-the-log/823507 — identifier mismatch log
- https://community.home-assistant.io/t/catastrophic-zigbee2mqtt-failure/924788 — about 120 devices lost
- https://community.home-assistant.io/t/complete-zigbee2mqtt-failure/941702 — about 4,000 pairings in 22 months (one user)
- https://community.home-assistant.io/t/todays-slzb-06-firmware-update-killed-zigbee2mqtt-help/867044 — coordinator firmware update takes the mesh down
- https://github.com/Koenkk/zigbee2mqtt/issues/23869 — devices offline daily
- https://community.home-assistant.io/t/zigbee2mqtt-no-devices-after-restore/918293 — restored database held only the coordinator
- https://community.home-assistant.io/t/aeotec-gen-5-z-stick-migration-to-800-series-controller-help/796253 — migration failure and bricked stick
- https://community.home-assistant.io/t/zooz-800-to-zwa-2-migration/949117 — unsupported memory format
- https://community.home-assistant.io/t/cannot-restore-nvm-backup-from-uzb-fw5-37-sdk-6-81-1/927083 — size mismatch; misleading toggle
- https://community.home-assistant.io/t/z-wave-devices-alive-after-stick-migration-but-no-control-entities-created/948020 — nodes alive, entities missing
- https://github.com/zwave-js/backlog/issues/102 — decision not to reset the old controller during migration
- https://github.com/home-assistant/core/pull/144413 — restore had to wait for driver readiness
- https://www.home-assistant.io/integrations/zwave_js/ — controller backup and restore semantics
- https://community.home-assistant.io/t/zwave-failed-backup-restore/920468 — forced migration, controller not recognised
- https://community.home-assistant.io/t/thread-border-router-required-error-when-setting-up-matter-device-on-ios-app/765161 — fix is syncing credentials
- https://github.com/home-assistant/addons/issues/4265 — transport option breaks commissioning
- https://www.home-assistant.io/integrations/matter/ — IPv6 and multicast caveats
- https://community.home-assistant.io/t/struggling-with-matter-over-thread-unstable-otbr-setup-and-connectivity-issues/939127 — border-router instability
- https://community.home-assistant.io/t/all-things-matter/1029028 — decommissioned and stuck
- https://community.home-assistant.io/t/unable-to-add-additional-aqara-p2-sensors-matter-thread/906310 — commissioning dead end
- https://community.home-assistant.io/t/wth-ha-doesnt-gracefully-handle-vlans-or-multiple-network-interfaces/1031317 — 48 posts on segmented networks
- https://community.home-assistant.io/t/duckdns-and-expired-certificates-the-date-of-the-home-assistant-certificate-is-invalid-please-review-the-home-assistant-certificate/616030 — expired certificate locks out app and web
- https://community.home-assistant.io/t/how-do-i-automatically-renew-lets-encrypt-certificate-automatically/886968 — certificate add-on does not renew by itself
- https://github.com/home-assistant/addons/issues/4113 — wildcard certificates broken, August 2025
- https://github.com/home-assistant/addons/issues/4119 — issuer rate-limit lockout
- https://community.home-assistant.io/t/remote-access-duckdns-not-working-anymore-both-web-app/920166 — dynamic-DNS reliability doubts
- https://smarthomescene.com/top-picks/best-home-assistant-remote-access-methods-compared/ — nine remote-access methods compared
- https://smarthomeentry.com/en/nabu-casa-vs-cloudflare-tunnel — subscription versus tunnel trade-offs
- https://companion.home-assistant.io/docs/troubleshooting/networking/ — SSID and location requirements
- https://companion.home-assistant.io/docs/getting_started/connection-security-level/ — security modes
- https://github.com/home-assistant/iOS/issues/3259 — 2024.12 stopped falling back to the internal URL
- https://github.com/home-assistant/android/issues/5013 — closed as working as designed
- https://community.home-assistant.io/t/wth-is-there-no-option-to-set-multiple-urls-for-the-ha-server-on-companion-app/808730 — "try local first" request
- https://www.home-assistant.io/more-info/unsupported/software/ — extra software marks the system unhealthy
- https://contributors.home-assistant.io/os/supervisor/resolution-center/ — unhealthy blocks most updates
- https://community.home-assistant.io/t/you-are-running-an-unsupported-installation-what-does-it-mean/350715 — blocked from upgrading
- https://community.home-assistant.io/t/ha-core-2024-1-4-update-failure/676476 — empty file blocks an update
- https://community.home-assistant.io/t/wth-does-every-integration-get-the-keys-to-my-whole-house/1033549 — no capability scoping

### 6.4 Automations and debugging (AUTO)

- https://community.home-assistant.io/t/wth-comments-disappear-from-yaml-editor/802437 — 403 votes
- https://community.home-assistant.io/t/wth-why-isn-t-there-a-flow-editor-for-automations/802484 — 357 votes
- https://community.home-assistant.io/t/make-scripts-automations-editable-from-ui-independent-of-yaml-file/410800 — whole-file reformat on save
- https://github.com/home-assistant/core/issues/155519 — UI edit writes a duplicate that overrides a packaged automation
- https://community.home-assistant.io/t/do-you-utilise-github-to-track-changes-in-your-configuration-if-you-use-the-ha-ui-to-create-automations/747061 — configuration-as-code lost
- https://www.home-assistant.io/docs/automation/yaml/ — UI-managed automations file
- https://community.home-assistant.io/t/automations-editing-is-stilly-now/930443 — 650-line script pins a CPU core
- https://community.home-assistant.io/t/wth-are-templates-so-hard-to-use/1032016 — 64 votes; string concatenation example
- https://community.home-assistant.io/t/wth-cant-i-tell-where-a-broken-template-came-from/1030898 — 91 votes
- https://www.home-assistant.io/docs/templating/debugging/ — states are text; common mistakes
- https://community.home-assistant.io/t/sensor-template-yields-unknown-in-configuration-but-works-in-dev-tool-template/369038 — one division by zero breaks a sensor
- https://community.home-assistant.io/t/trigger-template-sensor-unexpectedly-reset-to-zero/931473 — trigger-based template reset
- https://community.home-assistant.io/t/wth-templating-in-triggers/1032406 — templates not allowed in state triggers
- https://www.home-assistant.io/docs/automation/testing/ — last five traces; manual run skips triggers
- https://community.home-assistant.io/t/wth-are-automation-traces-so-difficult-to-read/1035530 — 54 votes
- https://community.home-assistant.io/t/wth-can-t-we-change-the-number-of-traces-for-all-automations-in-one-spot/803584 — 19 votes (2024)
- https://community.home-assistant.io/t/wth-isn-t-it-possible-to-set-the-number-of-traces-of-an-automation-via-the-gui/1032404 — 27 votes (2026)
- https://community.home-assistant.io/t/wth-why-arent-automation-errors-logged-with-their-traces/1032213 — 22 votes
- https://community.home-assistant.io/t/wth-automation-trace-timeline-actions-triggering-automations-considered-manual-triggers/1032805 — chained run shown as manual
- https://community.home-assistant.io/t/wth-why-do-some-activities-have-no-apparent-cause/1035121 — radio-group cause not recorded
- https://www.home-assistant.io/blog/2026/09/02/release-20269 — activity "why it changed" chain
- https://www.home-assistant.io/docs/automation/troubleshooting/ — trace symptoms, duplicate triggers
- https://community.home-assistant.io/t/wth-can-t-we-still-mock-our-automation/1031122 — 91 votes
- https://community.home-assistant.io/t/wth-why-can-t-i-test-an-automation-trigger/1031275 — 45 votes
- https://community.home-assistant.io/t/wth-automations-and-scripts-need-a-real-debug-mode-breakpoints-stepping-variable-inspection/1036506 — debugger request
- https://community.home-assistant.io/t/wth-can-t-i-click-a-block-in-an-automation-trace-to-jump-straight-to-editing-it/1036821 — no jump from trace to editor
- https://www.home-assistant.io/docs/automation/modes — run modes; restart loses waits
- https://www.home-assistant.io/docs/automation/editor/ — blueprint automations have no mode option
- https://community.home-assistant.io/t/automation-trigger-switch-on-for-10-minutes-doesnt-trigger-after-automation-reload/390732 — duration trigger reset by reload
- https://community.home-assistant.io/t/status-of-for-trigger/333591 — long durations inadvisable
- https://www.thecandidstartup.org/2025/10/20/home-assistant-concurrency-model.html — undocumented cross-automation concurrency
- https://community.home-assistant.io/t/wth-can-t-i-get-notified-when-an-automation-fails/1032949 — 50 votes; feedback-loop story
- https://community.home-assistant.io/t/wth-why-is-ignoring-unknown-unavailable-states-so-difficult/809914 — 43 votes
- https://github.com/home-assistant/core/issues/158810 — false triggers from `unavailable`
- https://community.home-assistant.io/t/can-i-add-a-condition-to-an-automation-to-not-run-if-entity-was-recently-unavailable/916554 — numeric triggers have no filter
- https://community.home-assistant.io/t/gate-opens-alone-after-ha-start/896566 — gate opens after restart
- https://community.home-assistant.io/t/help-with-event-entity-triggers/843200 — restored event entities re-fire
- https://www.home-assistant.io/docs/automation/using_blueprints/ — take control is one-way
- https://community.home-assistant.io/t/blueprint-yaml-code-not-showing-while-choosing-edit-in-yaml/961228 — no UI blueprint editor
- https://community.home-assistant.io/t/wth-can-t-automations-and-blueprints-remember-anything-between-runs/1035148 — 13 votes
- https://community.home-assistant.io/t/wth-automation-only-able-to-trigger-actions-within-another-automation-instead-of-triggering-automation-as-a-trigger/1035768 — no sub-flow composition
- https://community.home-assistant.io/t/advanced-automations-in-home-assistant/1004074 — 40 to 80 copied automations
- https://community.home-assistant.io/t/adding-additional-conditions-to-your-blueprints/917223 — blueprint extension friction
- https://community.home-assistant.io/t/wth-does-home-assistant-not-proactively-tell-me-when-something-is-not-working/1031061 — 71 votes
- https://community.home-assistant.io/t/wth-can-t-home-assistant-tell-me-when-my-home-automation-is-broken/1033515 — 48 votes
- https://community.home-assistant.io/t/wth-why-isnt-spook-a-standard-functionality/1033231 — 53 votes
- https://community.home-assistant.io/t/wth-don-t-automations-and-scripts-have-version-history/1032339 — 132 votes
- https://community.home-assistant.io/t/wth-why-last-changed-still-doesn-t-survive-restart/1031117 — 337 votes
- https://community.home-assistant.io/t/option-to-revert-previous-automation-ui/927952 — no revert of the editor redesign
- https://github.com/home-assistant/frontend/issues/28753 — blueprint automation editor "unusably slow"
- https://github.com/home-assistant/frontend/issues/55519 — conditions editor "unusably slow"
- https://community.home-assistant.io/t/wth-automation-ui-hard-to-read/1034847 — nested UI harder to read than text
- https://community.home-assistant.io/t/2025-9-features-for-tiles-and-automations-for-miles/927141 — reaction to the 2025.9 editor
- https://community.home-assistant.io/t/wth-its-not-possible-to-add-remarks-to-my-yaml-automations-and-scripts/1032454 — remarks request (2026)
- https://community.home-assistant.io/t/wth-no-comments-on-ui-edited-yaml/1032160 — comments still lost
- https://news.ycombinator.com/item?id=42813513 — discussion of YAML versus guided automation
- https://nodered.org/blog/2025/12/03/node-red-roadmap-to-5 — Node-RED 4.x in maintenance mode
- https://discourse.nodered.org/t/home-assistant-entities-from-node-red-missing-after-ha-2025-6-1-update/97697 — bridge is community-maintained

### 6.5 Onboarding, naming and dashboards (ONB)

- https://community.home-assistant.io/t/wth-changing-entity-id-breaks-automations-and-other-references/1030958 — 270 topic votes; rename breaks references
- https://community.home-assistant.io/t/rename-of-device-containing-breaks-automations-and-dashboards/875262 — "by design"
- https://community.home-assistant.io/t/auto-rename-entities-on-automations-scripts-and-so-on/884803 — request for automatic reference updates
- https://github.com/home-assistant/core/issues/173125 — area-prefixed IDs; 272 comments
- https://www.home-assistant.io/docs/configuration/customizing-entities/ — entity ID is the automation key
- https://www.xda-developers.com/stopped-renaming-devices-home-assistant-after-automations-silently-broke/ — rename orphans references
- https://community.home-assistant.io/t/naming-things/1030874 — 68 devices, 1,000+ entities renamed (one user; partly disputed)
- https://www.home-assistant.io/blog/2026/11/03/naming-things-in-home-assistant — official naming rationale
- https://github.com/home-assistant/core/issues/190581 — tile-card prefix regression
- https://github.com/home-assistant/frontend/issues/51686 — 37 of top 60 custom cards needed changes
- https://github.com/home-assistant/frontend/issues/15757 — entity IDs not always renamed with the device
- https://community.home-assistant.io/t/entity-name-not-changed-when-device-name-changed/407628 — hardware-derived entity IDs persist
- https://community.home-assistant.io/t/wth-doesn-t-home-assistant-base-its-naming-standard-on-time-tested-uri-url-urn-surrogate-key-and-party-role-patterns/1037129 — request to separate location from identity
- https://community.home-assistant.io/t/do-labels-propagate-down-the-area-device-entity-hierarchy/729021 — labels do not inherit
- https://community.home-assistant.io/t/wth-why-cant-i-have-an-easy-way-without-going-through-many-menus-to-expose-hide-entities-on-google-home/814173 — 120-hour estimate (one user)
- https://community.home-assistant.io/t/wth-i-cant-bulk-assign-areas/1030981 — bulk assignment gaps
- https://community.home-assistant.io/t/wth-why-cant-we-assign-devices-to-multiple-areas/1031022 — 65 replies
- https://community.home-assistant.io/t/wth-areas-dont-propagate-from-the-device-down-to-the-entities-of-the-device/1035379 — inheritance confusion
- https://developers.home-assistant.io/blog/2025/08/01/suggested-area-removed-from-deviceentry/ — suggested-area hint removed
- https://community.home-assistant.io/t/hierarchical-entity-picker-during-device-onboarding/900491 — entity explosion at onboarding
- https://github.com/home-assistant/architecture/issues/276 — 400-entity example
- https://github.com/blakeblackshear/frigate-hass-integration/issues/256 — 339 entities
- https://github.com/home-assistant/core/pull/190696 — more than 700 irrelevant entities
- https://www.home-assistant.io/blog/2021/11/03/release-202111/ — entity categories introduced
- https://community.home-assistant.io/t/wth-overview-dashboard-needs-to-be-able-to-roll-up-areas/818122 — default overview unusable at scale
- https://community.home-assistant.io/t/wth-dashboards/809049 — dashboards packed and static
- https://www.home-assistant.io/blog/2025/04/02/release-20254/ — areas dashboard; default "quickly becomes limited"
- https://www.home-assistant.io/blog/2025/09/03/release-20259/ — home dashboard; automation editor sidebar
- https://www.home-assistant.io/blog/2025/10/01/release-202510/ — suggested-entity sections
- https://smarthomesensei.com/articles/home-assistant-dashboard-setup-guide/ — "overwhelming by week two"
- https://automatemyhome.net/blog/smart-home-dashboard-guide/ — 40 hours on a dashboard
- https://www.revimote.com/guides/home-assistant-vs-ecosystem-platform/ — 10–40 hours initial setup
- https://openclaw.ghost.io/400-devices-how-i-learned-to-manage-a-smart-home-without-losing-my-mind/ — about 40 hours for 400 devices
- https://news.ycombinator.com/item?id=49986882 — commissioned floor-plan dashboard discussion
- https://community.home-assistant.io/t/wth-cant-i-set-a-default-dashboard-per-device/1033505 — per-surface default regressed
- https://community.home-assistant.io/t/why-cant-we-specify-dashboard-type-mobile-tablet-desktop-custom/804765 — surface scoping request
- https://community.home-assistant.io/t/shared-dashboard-view-between-tablet-and-phone/854088 — duplicated views
- https://community.home-assistant.io/t/using-different-dashboards-for-different-devices/224569 — four manual dashboards
- https://community.home-assistant.io/t/wth-dashboard-suggestions-based-on-the-room/804899 — room-aware suggestions request
- https://community.home-assistant.io/t/wth-cant-dashboard-view-icons-change-with-entity-states-or-show-notification-badges/1031474 — reactive icons need community cards
- https://community.home-assistant.io/t/wth-why-is-there-no-hide-entity-or-hide-card/1037444 — no simple hide
- https://community.home-assistant.io/t/dashboard-arrangement/865719 — layout struggle
- https://github.com/piitaya/lovelace-mushroom — widely used community card set
- https://github.com/thomasloven/lovelace-card-mod — CSS injection card
- https://github.com/kalkih/mini-graph-card — community graph card
- https://community.home-assistant.io/t/wth-are-integrations-and-addons-in-two-separate-places/807519 — two places to install
- https://community.home-assistant.io/t/i-cannot-add-sonos-one-to-ha/822213 — discovery failure, hard-coded address
- https://www.home-assistant.io/integrations/nest — multi-console cloud setup
- https://github.com/home-assistant/home-assistant.io/issues/37866 — "a bunch of hours"
- https://community.home-assistant.io/t/google-nest-unknown-error-talking-to-cloud-pub-sub-see-logs/831434 — three weeks to reinstall
- https://community.smartthings.com/t/changes-to-the-smartthings-integration-for-home-assistant-what-s-happening-and-what-you-need-to-do/311942 — paid plan and 24-hour token from 15 December 2026
- https://www.home-assistant.io/integrations/smartthings/ — paid plan warning
- https://github.com/home-assistant/core/issues/80278 — Tuya developer account no longer needed
- https://community.home-assistant.io/t/wth-can-i-not-replace-devices-with-new-ones-easily/1031248 — replacement breaks references
- https://community.home-assistant.io/t/wth-replace-device-wizard/1030906 — "why isn't this a thing yet?"
- https://community.home-assistant.io/t/wth-can-t-i-replace-an-energy-monitor-without-losing-all-its-stats-in-the-energy-dashboard/1030894 — statistics lost on swap
- https://github.com/OpenHomeFoundation/roadmap/issues/85 — replacement roadmap item, draft
- https://github.com/home-assistant/architecture/discussions/1088 — 2024 replacement discussion, closed
- https://github.com/home-assistant/core/issues/106159 — duplicate suffixed sensors after firmware change
- https://community.home-assistant.io/t/wth-cant-home-assistant-represent-the-actual-things-in-my-home-separately-from-the-devices-that-make-them-smart/1033199 — request for a "thing" separate from hardware

### 6.6 Voice, AI and the Jarvis gap (VOICE)

- https://community.home-assistant.io/t/home-assistant-voice-preview-edition-weak-mic/814551 — 19-post microphone and wake-word thread
- https://news.ycombinator.com/item?id=47398534 — 425 points; 95% versus 30% household report
- https://community.home-assistant.io/t/home-assistant-voice-pe-wake-word/814502/18 — synthetic training-data critique
- https://community.home-assistant.io/t/wth-female-voice-has-trouble-waking-voice-pe/1032572 — partner must lower her voice
- https://community.home-assistant.io/t/wth-not-make-default-wake-word-on-official-home-assistant-branded-voice-hardware-something-other-than-okay-nabu/805415 — default wake word complaint
- https://github.com/home-assistant/core/issues/157762 — first-to-arrive arbitration; closed stale
- https://community.home-assistant.io/t/vpe-multiple-satellites-which-wins-on-wake-word-does-not-work-well/1019767 — wrong satellite wins
- https://community.home-assistant.io/t/alexa-style-esp-echo-spatial-perception/1010310 — no nearest-satellite arbitration
- https://community.home-assistant.io/t/voice-satellite-comparison-ha-voice-pe-vs-futureproofhomes-satellite1-vs-seeed-respeaker-xvf3800/1026509/2 — seven satellites, two to four wake
- https://community.home-assistant.io/t/voice-preview-edition-pain-points-survey/963552 — household stopped using voice
- https://community.home-assistant.io/t/the-current-state-of-voice-july-2024/746829 — per-satellite permissions wanted
- https://github.com/esphome/home-assistant-voice-pe/issues/537 — satellite triggers itself while speaking
- https://github.com/esphome/home-assistant-voice-pe/issues/514 — indicator off before the answer starts
- https://github.com/esphome/home-assistant-voice-pe/issues/341 — responses on the wrong satellite
- https://github.com/home-assistant/core/issues/138889 — response played on the wrong device
- https://github.com/home-assistant/core/issues/158445 — cloud voice pipeline broken after 2025.12
- https://github.com/home-assistant/core/issues/97214 — shortcut invocations leave no debug run
- https://community.home-assistant.io/t/wth-is-up-with-voice-preview/1030929 — "still preview?"
- https://community.home-assistant.io/t/voice-pe-implementing-display-of-named-timers-in-ha-working-sort-of/816883 — timers live only in firmware
- https://www.matteralpha.com/review/home-assistant-voice-preview-edition-review — 5–10 s local waits on the entry hub
- https://www.ct.nl/reviews/home-assistant-voice-preview-edition-review/ — non-English recognition limits
- https://techteamgb.co.uk/2025/02/10/home-assistant-voice-review-local-ai-assistant-alexa-amazon-echo-replacement/ — hardware-derived names; slow larger models
- https://www.xda-developers.com/voice-control-home-assistant-answers-faster-than-alexa-hardware-had/ — sub-second closed-vocabulary recognition; 2025.10 chime
- https://computingforgeeks.com/best-voice-assistant-home-assistant/ — recognition latency matrix (synthetic)
- https://www.hackster.io/zvikapika/hey-jarvis-meet-hermes-an-esp32-s3-voice-agent-for-home-7cbfcd — answer about 4 s, tool call about 8 s
- https://community.home-assistant.io/t/voice-pe-an-old-optiplex-beat-my-mac-studio-gigaam-silero-numbers-inside/1033869 — local recognition 0.19–0.33 s on a desktop
- https://community.home-assistant.io/t/help-with-automation-turning-off-all-lights/821125 — "all lights off" takes 30–60 s
- https://github.com/home-assistant/architecture/discussions/1540 — proposal to move audio into conversation entities
- https://www.bigiron.cc/guides/assist-custom-sentences-intents-aliases-cheatsheet — closed-world sentence matching
- https://www.bigiron.cc/guides/letting-an-llm-control-home-assistant-entity-exposure-and-guardrails — exposure is the context window
- https://www.bigiron.cc/guides/home-assistant-local-llm-conversation-agent-with-ollama — every exposed entity in every request
- https://www.home-assistant.io/voice_control/best_practices — expose the minimum; naming homework
- https://community.home-assistant.io/t/ability-to-turn-off-default-intents-for-assist/636954 — built-in intents cannot be disabled
- https://community.home-assistant.io/t/override-or-disable-built-in-intents/663801 — built-ins override custom intents
- https://community.home-assistant.io/t/is-there-a-backend-way-to-remove-media-player-intents/1023929 — media intents fire with nothing exposed
- https://community.home-assistant.io/t/assist-with-assist-checked-ignores-system-prompt/957848 — prompt does not affect built-ins
- https://www.home-assistant.io/integrations/conversation/ — sentence packs; extend, not replace
- https://contributors.home-assistant.io/translate/voice/how-assist-understands/ — staged pipeline description
- https://community.home-assistant.io/t/wth-are-all-new-entities-exposed-to-assist-by-default/803889 — 6,000 entities auto-exposed
- https://github.com/LeeGyeongPil/assist-budget — 207 entities, 4,840-token prompt
- https://www.home-assistant.io/integrations/ollama/ — fewer than 25 entities recommended
- https://www.home-assistant.io/integrations/openai_conversation/ — 4.1% of active installations
- https://www.home-assistant.io/integrations/llm/ — two tool sets; "doesn't ask you before it acts"
- https://community.home-assistant.io/t/how-to-get-local-llm-working-correctly-with-assist/983018 — claims success, light stays off
- https://community.home-assistant.io/t/ai-voice-control-for-home-assistant-fully-local/715955 — wrong target about 20% (one developer)
- https://community.home-assistant.io/t/using-llama-3-to-control-home-assistant/743937 — wrong-target control
- https://community.home-assistant.io/t/ollama-slow-when-control-home-assistant-is-enabled/820287/7 — control floods the model
- https://community.home-assistant.io/t/voice-assistants-trust-the-user-not-the-state/814194 — stale state in model context
- https://community.home-assistant.io/t/wth-can-the-kids-trigger-any-voice-command/809586 — speaker recognition request
- https://www.safebreach.com/blog/invitation-is-all-you-need-hacking-gemini/ — indirect injection through invitations
- https://arxiv.org/html/2508.12175 — 14 scenarios, 73% high or critical
- https://www.bleepingcomputer.com/news/security/google-calendar-invites-let-researchers-hijack-gemini-to-leak-user-data/ — independent coverage
- https://github.com/homeassistant-ai/ha-mcp/security — authenticated clients treated as trusted
- https://publicasta.com/smart_home/home_assistant_2026_10_mcp_security_checklist?lang=en — exposed context leaks routines
- https://privacyinternational.org/long-read/5555/your-future-ai-assistant-still-needs-earn-your-trust/ — audit and choke-point requirements
- https://www.smarthomescene.com/guides/home-assistant-chatgpt-integration/ — audio leaves the network on every command
- https://help.openai.com/en/articles/10306912-sharing-feedback-evaluation-and-fine-tuning-data-and-api-inputs-and-outputs-with-openai — API data-sharing defaults
- https://community.home-assistant.io/t/wth-why-ha-doesnt-predict-my-wishes/220481 — "proactive software that is wrong gets turned off"
- https://www.home-assistant.io/blog/2025/05/09/roadmap-2025h1/ — proactive suggestion as a vision
- https://community.home-assistant.io/t/wth-integrations-dont-come-with-suggested-dashboard-cards/1035064 — ready-made automations request
- https://community.home-assistant.io/t/jarvis-aio/1027117 — community proactive butler
- https://github.com/sam3gp8/jarvis-aio — autonomy only after repeated acceptance
- https://github.com/Igypop78/pattern-pilot — habit mining with its own 120-day store
- https://tinkermyhome.com/en/projects/pattern-pilot/ — 10 days too short; who-did-it inference
- https://hackaday.com/2026/02/08/habit-detection-for-home-assistant/ — habit-detection sidecar
- https://github.com/OpenHomeFoundation/roadmap/issues/159 — "make Assist remember"
- https://github.com/OpenHomeFoundation/roadmap/issues/157 — context awareness; excludes proactive suggestions
- https://github.com/OpenHomeFoundation/roadmap/issues/53 — AI discoverability and a global off switch
- https://community.home-assistant.io/t/wth-multiple-assist-satellites-can-t-share-one-conversation/1034769 — conversation per satellite
- https://community.home-assistant.io/t/wth-the-assist-conversation-context-expires-after-a-hard-coded-5-minutes/1034772 — five-minute expiry
- https://community.home-assistant.io/t/wth-can-t-i-keep-more-than-10-assist-debug-runs/1035585 — ten debug runs
- https://community.home-assistant.io/t/wth-are-assist-debug-runs-lost-on-every-restart/1035587 — lost on restart
- https://community.home-assistant.io/t/how-can-i-increase-the-amount-of-traces-for-assist/961683 — trace limit

### 6.7 Developers and the Marketplace (DEV)

- https://contributors.home-assistant.io/blog/2026/12/01/new-integrations-go-to-the-marketplace/ — the freeze: "we can't keep up"; curation without application
- https://www.xda-developers.com/home-assistant-is-no-longer-accepting-new-integrations-as-it-opens-up-the-marketplace-for-them/ — independent coverage
- https://www.mobiflip.de/home-assistant-neue-integrationen-nur-noch-ueber-den-marketplace/ — coverage noting the discovery gap
- https://github.com/home-assistant/core/pulls — about 1,071 open pull requests on 2026-12-01
- https://github.com/home-assistant/core/pulls?q=is%3Apr+is%3Aopen+label%3Anew-integration+sort%3Acreated-asc — 19 open versus 2,349 closed; oldest 403 days
- https://github.com/home-assistant/core/pull/175855 — cut to one platform, then marked stale
- https://community.home-assistant.io/t/wth-why-does-it-take-more-than-half-a-year-to-get-your-pr-reviewed-by-a-core-developer/471647 — multi-month review waits (2022)
- https://contributors.home-assistant.io/core/integrations/create/ — minimal first pull request rule
- https://community.home-assistant.io/t/manufacturer-governance-model-before-requesting-core-inclusion-official-slow-repo-vs-active-community-fork/1022497 — author reached the top tier to be eligible
- https://contributors.home-assistant.io/blog/2024/11/20/integration-quality-scale/ — 2024 rework; existing grades dropped
- https://github.com/home-assistant/architecture/blob/master/adr/0022-integration-quality-scale.md — tiers and downgrade rule
- https://contributors.home-assistant.io/core/quality-scale/ — 54 rules
- https://www.home-assistant.io/docs/quality_scale/ — tier characteristics
- https://contributors.home-assistant.io/core/quality-scale/quality-scale-file/ — enforcement by build checks
- https://contributors.home-assistant.io/core/quality-scale/strict-typing/ — strict typing rule
- https://contributors.home-assistant.io/core/quality-scale/dependency-transparency/ — exact pins, public builds
- https://github.com/home-assistant/core/pull/192084 — 69 rules across 50 integrations flipped
- https://community.home-assistant.io/t/ha-2025-5-esphome-device-names-now-on-frontend/888042 — tier work renamed thousands of entities
- https://community.home-assistant.io/t/default-automations-for-common-devices/969230 — functionality removed to climb the scale (one regular's view)
- https://www.home-assistant.io/faq/problems-with-dependencies/ — dependency problems come from custom integrations
- https://community.home-assistant.io/t/managing-pymodbus-versions-in-custom-integrations/823773 — shared environment, no isolation
- https://github.com/tomwellnitz/Webasto-Next-Modbus/pull/89 — 2026.7 pin conflict
- https://community.home-assistant.io/t/shelly-for-hass-stopped-working-after-upgrade-to-2022-3-problem-with-paho-mqtt/398448 — MQTT client pin conflict
- https://community.home-assistant.io/t/how-to-modify-core-integration-for-testing/734546 — no supported dependency override
- https://community.home-assistant.io/t/upgrading-homeassistant-core-in-a-python-ve/420027?page=2 — interpreter deprecation warning
- https://github.com/home-assistant/core/issues/132428 — standard-library change kills an abandoned integration; 80 devices
- https://code.brunner.ninja/home-assistant/core/commit/7abe2896813d79636218de5345eedaef74571686 — Python 3.14 support lands
- https://github.com/homeassistant-ai/ha-mcp/issues/699 — downstream project chasing the interpreter
- https://github.com/davidcoulson/ha-hot-reload — 97 s restart versus 2.2 s hot reload (one developer, 158 restarts)
- https://community.home-assistant.io/t/hotreload-with-docker-devcontainer/534884 — code loads only at start-up
- https://community.home-assistant.io/t/component-python-debugging/217904 — restart on every change
- https://github.com/home-assistant/core/issues/128639 — scaffold broken for months
- https://community.home-assistant.io/t/developing-extending-extension-best-approach-without-dedicated-dev-system/916351 — newcomer workflow confusion
- https://community.home-assistant.io/t/wth-why-is-building-custom-cards-so-hard/803906 — "I gave up"
- https://contributors.home-assistant.io/blog/2026/11/24/dashboard-cards-zip-files/ — cards move to ZIP packaging
- https://contributors.home-assistant.io/blog/2026/11/25/frontend-component-updates-2026.12/ — frontend components removed
- https://www.home-assistant.io/integrations/marketplace/ — warning text; 58.1% presence
- https://github.com/home-assistant/core/pull/183502 — "no signatures or checksums"
- https://contributors.home-assistant.io/marketplace/guides/integrations/ — publishing through a repository
- https://www.home-assistant.io/blog/2021/01/22/security-disclosure/ — 2021 custom-integration disclosure
- https://app.opencve.io/cve/?vendor=home-assistant — CVE listing
- https://community.home-assistant.io/t/wth-market-place-security-show-new-external-connections/1032800 — egress visibility request
- https://community.home-assistant.io/t/open-the-marketplace-and-read-the-warning-first-installing-and-updating-work-once-it-is-accepted-appears-when-updating-hacs/1027176 — "this warning makes no sense"
- https://dev.to/mango7777/hacs-is-becoming-home-assistants-built-in-marketplace-check-these-things-before-202611-42mi — "the warning label is not vetting"
- https://elvenkeep.com/hacs-is-becoming-a-built-in-marketplace-in-home-assistant-2026-11-convenience-is-not-the-same-as-trust/ — "a menu entry is not an audit"
- https://community.home-assistant.io/t/ha-is-bringing-hacs-into-core-as-marketplace/1027631 — community reaction thread
- https://contributors.home-assistant.io/core/integrations/file-structure/ — same-domain custom integration overrides a built-in
- https://github.com/home-assistant/core/issues/169994 — shadowing called a feature; closed
- https://github.com/home-assistant/frontend/pull/22295 — warning icon for overrides
- https://community.home-assistant.io/t/integration-development-using-existing-js-code/348609 — Node.js project told to use a sidecar
- https://github.com/home-assistant/architecture/issues/490 — sandboxed polyglot request, closed
- https://community.home-assistant.io/t/rewrite-the-ha-core-in-a-compiled-language/609708 — integrations run in the core process
- https://github.com/SukramJ/openccu-loom — Go daemon outside HA
- https://github.com/jcrigby/marge — Rust HA-compatible core with WASM extension tier
- https://contributors.home-assistant.io/blog/2026/07/21/device-registry-single-config-entry/ — device registry restriction (July 2026)
- https://contributors.home-assistant.io/blog/2026/08/24/device-registry-follow-up-changes/ — follow-up registry deprecations
- https://contributors.home-assistant.io/blog/2026/07/20/ai-policy/ — AI contribution policy
- https://contributors.home-assistant.io/blog/2026/09/30/probatio-validation-engine/ — validation engine replaced
- https://contributors.home-assistant.io/blog/2026/10/17/debug-console/ — in-process debug console
