# Home Assistant's pain points

## Summary

- Home Assistant is large and still growing: 749,225 installations reported opt-in analytics on 2026-12-01, and the Open Home Foundation claims more than two million active installations in 2025 [1][4]. The pain below is structural, not a demand problem.
- The core is one Python process holding every integration, a volatile state machine and a default-on recorder. Of the 588,286 installations that report a recorder engine, 563,784 (95.8%) use SQLite, and the recorder writes every state change with a 10-day purge [1][7][16].
- Upgrade cost is continuous: the 23 monthly releases from 2025.1 to 2026.11 document 243 backward-incompatible changes; 2026.11 alone lists 45 [20][21].
- Custom code is now the front door. 7,489 custom integrations are reported and 23.3% of installations reporting integrations also report HACS [2]; since 2026-12-01 Home Assistant no longer accepts new integrations into Core and sends them to the Marketplace instead [49]. Marketplace content is explicitly unaudited and runs inside Home Assistant [26].
- Totem's design most directly addresses custom-code isolation, storage coupling and dependency conflicts. It only partly addresses upgrade churn, maintenance and platform fragmentation; these are architectural bets, not measured results.

## How it works

### Scale and surface area

Home Assistant's analytics are opt-in and "do not reflect the entire userbase" [3]. The 749,225 figure counts installations that reported in the last 60 days; integration percentages divide by 593,244, the number that share integration data [1][3]. The average installation that shares statistics runs 30 integrations, 417 states and 14 automations with two users [1]. The foundation claims over two million installations in 2025, up 28% [4].

Core ships 1,282 integrations on the development branch [15]; 1,003 of those are hub, device or service integrations [15]. The documentation index lists 1,453 integration entries [14]. Table 1 collects the headline numbers.

| Indicator | Value | As of | Source |
| --- | --- | --- | --- |
| Active opt-in installations | 749,225 | 2026-12-01 | [1] |
| Installations claimed by the foundation | over 2,000,000 in 2025, up 28% year on year | 2026-06-11 | [4] |
| Integrations in the core registry | 1,282 | dev branch, 2026-12-01 | [15] |
| Entries in the docs integration index | 1,453 | 2026.11 | [14] |
| Average per installation sharing statistics | 30 integrations, 417 states, 14 automations | 2026-12-01 | [1] |
| Open issues in core | 2,704 | 2026-12-01 | [46] |
| Issues opened since 2026-01-01 | 10,793 | 2026-12-01 | [47] |
| Open pull requests in core | 1,040 | 2026-12-01 | [48] |
| Installations on deprecated Core or Supervised | 14,571 (1.9%) | 2026-12-01 | [1] |
| Recorder installs on SQLite | 563,784 of 588,286 (95.8%) | 2026-12-01 | [1] |
| Integrations holding a quality tier | 379 of 1,453 (26.1%) | 2026.11 | [14] |
| Custom integration domains reported | 7,489 | 2026-12-01 | [2] |
| Installations reporting HACS | 138,191 (23.3%) | 2026-12-01 | [2] |

### One process, many integrations

Home Assistant Core is one Python process on an asyncio event loop with up to 64 worker threads for blocking work [5]. A blocking call "stalls all of Home Assistant until it returns" [33]. The project detects many blocking calls, but detection is not prevention [33]. Since 2024.4 integrations are imported in the executor; a custom integration can opt out, "understanding that system stability will be impacted" [34]. From 2026.7 the project blocks pyserial-asyncio because it sleeps inside the loop [35].

Integrations pin Python requirements to exact versions; Home Assistant installs them before load, and "if installing fails, the integration does not load" [10]. A shared environment holds one version of a package, so two integrations that pin different versions cannot both be satisfied.

The config model is flat. A config entry is "one set-up instance of an integration", such as one bridge or one account; it is stored, set up on every start, and carries data, options, subentries and runtime data [9]. States include SETUP_ERROR, which is not retried, and MIGRATION_ERROR [9]. Composition such as a bridge and its lights happens inside the integration's code, not as nested entries.

The state machine holds current truth and forgets at restart; registries remember entities, devices, areas, floors, labels, categories and issues, keeping the integration's value beside the user's, with the user's value winning [6]. Registries and config entries are JSON in .storage [6]. Clients use a WebSocket API (the frontend's main path), a REST API and webhooks; integrations can add WebSocket commands [8].

### Startup and the blast radius

Startup is staged: stage 0 loads logging, frontend, recorder and zeroconf with mostly no limit because a database migration must not be interrupted; stage 1 loads discovery, cloud and Supervisor with a 120-second limit; stage 2 loads everything else with a 300-second limit [5]. Integrations set up in parallel within a stage. A slow integration slows startup but does not stop it; if the configuration cannot be read, Home Assistant starts in recovery mode with only frontend, backups and cloud [5].

One October 2026 report after upgrading to 2026.10 says stream setup exceeded 300 seconds, startup proceeded without it, and 115 automations showed as unavailable [36]. A 2022 Pi 4 thread measured about six minutes per restart [37]. A 2025 issue reported a Pi 5 going from about 3% to 30% CPU after 2025.8 [32]. With 54 integrations, one user measured a 24-second Nest setup, 21.5-second Wyoming setup and 21-second Meross setup; removing two saved 30 seconds, and the numbers live in a panel under Repairs [44].

### The recorder is the default memory

The recorder is enabled by default as a dependency of History [16]. It listens to every event, commits every five seconds, keeps ten days and purges nightly [7][16]; SQLite is the default, and 95.8% of installations that report an engine use it [1][16].

One design choice is worth keeping: it runs in its own thread, so writes never hold up the event loop [7]. The costs are elsewhere. The docs warn about SD-card reaction time and life expectancy, suggest a 30-second commit interval, and require free space equal to the database size because a rebuild or schema upgrade may copy it; migrating between engines is unsupported [16]. Long-term statistics add five-minute and hourly summaries, with hourly kept forever [7].

One 2026 write-up measured 963 MB after six days, about 160 MB a day under a five-day retention [45]. A 2025 forum thread describes an 80 GB database with close to 3,000 entities [38]. These are individual reports, not project statistics.

### YAML and the UI are two half-systems

The configuration.yaml page says most can be configured from the UI, but "a small number of integrations and power-user features still need a few lines", and editing requires file access and an editor app [18]. The quality scale calls 271 documented integrations Legacy: only configurable via YAML, often without an active owner [12][14]. In the core registry, 233 of 1,003 hub, device and service integrations declare no config flow [15][10]. Policy points the other way: new integrations must reach Bronze, and Bronze requires config-flow [10][11].

Automations are the visible seam: created in the UI, stored in YAML, with automations.yaml managed by the UI and "Edit in YAML" as the escape hatch [17]. One 2026 thread says split files cannot be edited in the UI, and that 100 to 150 automations make UI saves slow [41]. Another asks the project not to forget YAML because the user keeps configuration in git to have "a working (versioned) copy" [40].

### A monthly train of breaking changes

Home Assistant releases on the first Wednesday of every month, with a beta the week before and roughly weekly patches after [19]. That is twelve feature releases plus patches; one 2026 forum request counts 48 updates a year and asks for stable profiles [39].

The notes have a "Backward-incompatible changes" section. Counting its items across the 23 releases from 2025.1 through 2026.11 gives 243 changes: 100 across 12 releases in 2025, 143 across 11 in 2026 [20]. Individual releases range from one (2025.6) to 45 (2026.11), with 2026.10 at 22 [24][21][22]. Table 2 shows the split by year.

| Period | Releases | Documented changes | Average per release |
| --- | --- | --- | --- |
| 2025.1 to 2025.12 | 12 | 100 | 8.3 |
| 2026.1 to 2026.11 | 11 | 143 | 13.0 |
| Total | 23 | 243 | 10.6 |

In 2026.11, entity names became device-plus-entity compositions, friendly_name was announced for deprecation in templates, and dashboards and custom cards changed [21]. A forum thread describes Tapo camera automations breaking [43]; another, from a user whose naming system has worked for eight years, says the change is ruining carefully laid out dashboards [42]. The same release moved HACS into Core as Marketplace: integration_entities('hacs') breaks, dashboard resource paths move, AppDaemon apps and Python scripts stop being managed, and old WebSocket commands need changes [26][27]. Two November issues report custom integrations not loading after the migration; how widespread that is remains unverified [28][29].

2026.3 moved to Python 3.14 [23]; an open issue reports custom integrations failing to install requirements, with ModuleNotFoundError in at least two [30]. An August issue reports 2026.8 breaking aiofiles-based integrations [31].

In May 2025 the project deprecated Core and Supervised installs and 32-bit architectures, with support ending at 2025.12; they were 2.5% and 3.3% of installs then [25]. In the 2026-12-01 analytics they are 1.0% each, or 14,571 installs, still reporting a year later [1].

The issue load is the background: 2,704 open issues, 10,793 opened since 2026-01-01, and 1,040 open pull requests on 2026-12-01 [46][47][48].

### Quality scale, custom code and the new front door

The quality scale was reworked in November 2024 into four cumulative tiers plus legacy, a rulebook and a per-integration file; the rework dropped every existing integration's scale, and each had to earn it back [13]. The rulebook has 54 rules: 20 Bronze, 10 Silver, 21 Gold, 3 Platinum [11]. New integrations must reach Bronze, which includes config-flow [10][11]; Works with Home Assistant devices require Gold [12].

Of 1,453 documented integrations, 379 (26.1%) hold a tier: 132 Platinum, 16 Gold, 79 Silver, 152 Bronze. Another 271 are Legacy, 69 Internal, and 734 have no score [14]. The labels are highest-tier counts, so 132 meet Platinum and 16 stop at Gold. Three quarters of the catalogue is unscored, legacy or internal, including 271 the docs say may lack an owner [12].

Custom integrations sit outside all of it: the Custom tier is community code that Home Assistant does "not review, security audit, maintain, or support" [12]. The 2026-12-01 analytics lists 7,489 custom domains and 2.03 million install reports [2]. HACS alone appears on 138,191 installations, 23.3% of those reporting integrations [2]. The tail is long: 3,566 (47.6%) have fewer than ten installations and 305 have at least 1,000 [2].

The Marketplace warning says its content "runs in Home Assistant", can access "your home, your data, and the system that runs Home Assistant", and "nothing published in the Marketplace is tested, audited, or supported" [26]. It can replace a built-in integration using the same domain, after which existing devices may break and built-in fixes stop [26]. Its catalog also has a Critical list of repositories that are uninstalled immediately, with a restart [50].

On 2026-12-01 the project stopped accepting new integrations into Core; new ones go to the Marketplace, and Core additions happen only through curation, with no application process [49]. The reason is capacity: "Most open pull requests in Core add a new integration", reviews take weeks or months, and maintainers spend their time there instead of on Home Assistant [49]. Existing Core integrations stay, and moving them out is under consideration but undecided [49]. The project admits the Marketplace is not ready: Core integrations still get discovery, Marketplace ones do not, and it wants better test and quality tools plus direct submission [49]. The Marketplace is itself an integration in Core, set up by default, reading a catalog of GitHub repositories in hacs/default [50].

That is the strongest evidence for Totem's adapter-first thesis and the strongest warning about it. The front door is now community code, but the quality scale, discovery and review remain attached to Core. A platform that makes every adapter first-class has to move those affordances with the code.

## What it means for Totem

Home Assistant's pain is concentrated where its architecture is coupled: code and dependencies in one process, storage in the default path, configuration split between files and a UI, and an entity model that carries display naming. Those are the places where Totem's primitives change the outcome rather than the packaging.

Table 3 ranks the eight pain points by how much the design can fix. Strong means Totem removes the mechanism; partial means it removes part and leaves provider, social or hardware causes; limited means the cause is mostly outside Totem.

| Rank | Pain | Evidence in Home Assistant | Totem lever | Fix |
| --- | --- | --- | --- | --- |
| 1 | Third-party code runs in the core process, unaudited | 7,489 custom integrations; 23.3% of installs report HACS; Marketplace content can read the home and the host [2][26] | Adapter processes or WASM, grants, capability diffs | Strong |
| 2 | The recorder is the default memory | Every state change written; 95.8% SQLite; 10-day purge; 80 GB databases reported [1][16][38] | Storage adapter, removable; retained schemas | Strong |
| 3 | One shared dependency environment | Requirements pinned and installed before load; one version per package; Python 3.14 broke custom installs [10][30] | Per-adapter dependency closure | Strong |
| 4 | One event loop and monolithic startup | A blocking call stalls everything; 300-second stage limits; 115 automations unavailable in one report [33][5][36] | Rust core, supervised adapters, progressive startup | Strong for blast radius, partial for network waits |
| 5 | YAML/UI split and flat config entries | 271 legacy YAML-only integrations; 233 of 1,003 without a config flow; split automation files cannot be edited in the UI [14][15][41] | Config schemas rendered by clients; stacked adapters | Partial |
| 6 | Quality and maintenance burden | 54 rules; 26.1% of integrations scored; 3,566 custom integrations under ten installs; Marketplace lacks Core's discovery and review [11][14][2][49] | Machine-checkable conformance, registry facts | Partial |
| 7 | Entity and name model churn | 45 breaking changes in 2026.11, including composed names and an announced friendly_name deprecation [21][42] | Things, paths and schemas; names outside the core | Partial |
| 8 | Platform, install and support fragmentation | 14,571 installs on deprecated methods [1]; 10,793 issues opened in 2026; 1,040 open PRs [47][48] | One binary, adapter ownership | Limited |

### Adapters

An HA integration is close to an adapter, but it owns code, packages, config entries, devices, entities, services and UI strings in one process [9][10]. A Totem adapter should own a path subtree and a set of schemas, nothing else. The Hue bridge case HA handles inside one integration becomes an adapter per level with its own grants and health (principle 2). And because config is a schema rendered by a client, the 233 integrations without a config flow and the 271 legacy YAML integrations become a migration problem, not a permanent second model [15][14]. HA also resolves one pinned version per package and refuses to load an integration whose install fails [10]; per-adapter runtimes make a Python 3.14 transition one adapter's problem [30]. The price is packaging and IPC.

### Flows

An HA automation is a flow bound to entity ids and stored in YAML the UI manages [17]. One October 2026 report left 115 automations unavailable while the file was intact [36]. A Totem flow should be data owned by a flow adapter, keyed by schemas rather than entity ids, so a provider failure produces failed-flow events rather than a blank list. Keep a text form for git and review; the 2026 requests to keep YAML and edit split files warn against one UI as the only source of truth [40][41].

### Events

HA's event bus feeds a state machine; the state machine forgets at restart and the recorder makes it durable [6][7]. That makes storage a dependency of history, logbook and energy [16]. Totem inverts it: the stream is truth, state is derived, storage subscribes. Retained schemas give new subscribers last values without a recorder; statistics and energy become storage or compute adapters. The recorder's own design is a precedent: off the event loop, batched every five seconds [7][16]. Keep the batching; drop the coupling.

### Things

HA's thing model is an entity with a domain, device, area, floor, labels and a user-editable name; state lives in the state machine, identity in registries [6]. The 2026.11 naming change shows how much display naming sits inside the model [21]. A Totem thing should be a path plus the schemas it speaks; brightness@1 and battery@1 describe a bulb and a car equally, and names belong in a naming adapter or client. Renaming must not touch routes, grants or history.

## Design implications

1. **Make storage a removable adapter with an explicit default.** Ship a storage adapter with ten days of retention, matching HA's default, and an ephemeral profile with no storage [16]. The core never writes; history, logbook and energy are clients of the storage adapter. CI should boot with the storage adapter removed and prove that flows still run and retained schemas still answer.

2. **Never run third-party adapter code in the core process.** Start adapters as processes or WASM components, enforce manifest grants for network, USB and radios, and restart a crashed adapter with backoff. A deliberately blocking adapter must not delay another adapter's events. The Marketplace warning is the failure mode to design against: code that can read the home, the data and the host because it runs inside the server [26].

3. **Give every adapter its own dependency closure.** Package adapters with pinned dependencies in an OCI image or a WASM component; do not resolve one global set of Python packages. A failed install emits an adapter.install_failed event and leaves every other adapter running [10].

4. **Declare configuration as a schema and render it in one client.** Every adapter manifest carries a config schema and an example; one config client generates the forms; adapters may ship optional panels but are not required to. Add YAML or JSON import and export so git-managed configuration keeps working [40]. No adapter should be YAML-only [12].

5. **Resolve adapter collisions explicitly.** HA lets a custom integration take over a built-in domain, after which built-in fixes stop and existing devices may break [26]. Totem needs one rule: a path or schema has one owner, and replacing an owner is a granted mount with a visible diff, never a silent shadow.

6. **Keep names out of the core.** Store ids, paths, schemas and labels in the core; put display names and composition in a naming adapter or client. Renaming a thing should be a metadata event, not a migration of routes and grants, and replaying a week of events after a rename must still resolve [21].

7. **Version schemas and publish the diff.** Put the major in the schema name, ship translation adapters between majors, and generate a machine-readable compatibility report for every release. Choose a deprecation window and enforce it; the alternative is HA's 243 documented changes with no machine-readable map [20][21].

8. **Start progressively, budget each adapter and emit its cost as events.** Let the API listen before every adapter is ready, report readiness per adapter, and serve retained values to early subscribers. A slow adapter emits adapter.slow with its name and elapsed time; safe mode starts core, API and storage only. Startup duration, event rate, poll latency, error count and restart count belong on the bus too, so "which adapter is slow" is a query rather than a panel under Repairs [5][36][44].

9. **Make the adapter registry a product, not a download list.** Sign artifacts, record installed versions, show the capability diff on update, and make rollback one action. Ship discovery, a test harness and quality checks with the registry. The 2026-12-01 announcement shows the cost of moving the front door before those tools exist: Core keeps discovery and review while Marketplace code does not have them yet [49][50].

## Open questions

1. **Does Totem ship storage by default?** Options: no storage, a ten-day recorder by default, or storage on first history query. Recommendation: the ten-day default with an ephemeral profile. HA's history, logbook and energy are load-bearing; a system that forgets everything on day one reads as broken, and principle 8 allows a default storage adapter [16].

2. **What shape is the Home Assistant bridge?** Options: host unmodified HA Python integrations in-process, talk to an existing HA instance over its WebSocket and REST APIs, or run HA Core as a sidecar. Recommendation: the API adapter first, the sidecar second, never in-process. Hosting HA's Python integrations imports the failure modes above: shared dependencies, blocking calls, unaudited custom code and no isolation [10][33][26]. This disagrees with the brief's "host unmodified HA Python integrations"; it needs a decision, not a silent compromise.

3. **Agent-first or file-first authoring?** Options: flows authored only through an agent or UI, text-first flows with agent assistance, or both. Recommendation: flows stored as versioned data with a text representation, the agent as an author and reviewer rather than a gatekeeper. HA users repeatedly ask for git-versioned YAML and editable split files; an agent that cannot be reviewed or diffed repeats the UI-only complaint [40][41].

4. **How is adapter trust represented?** Options: an open registry like HACS, a curated in-tree set like HA Core, or a signed registry with automated conformance and a "verified" flag. Recommendation: signed registry plus conformance checks, with verified as policy metadata. The tension is principle 1: a verified tier must not become a privileged code path. HA's 2026-12-01 decision makes this urgent: it moved new integrations to the Marketplace while admitting the Marketplace lacks discovery and is still improving its test and quality tools [49].

5. **What is the breaking-change policy?** Options: a monthly train with deprecations, continuous delivery with schema majors, or stable and fast channels. Recommendation: schema majors, a six-month deprecation window and a stable channel, with the generated compatibility report from implication 7. HA's cadence is a feature for contributors and a tax for users; one forum request for stable profiles shows the demand [39].

6. **Do built-ins get a privileged runtime?** Options: all adapters isolated, built-ins in-process for latency, or built-ins isolated but co-located. Recommendation: all isolated, with IPC optimised rather than privilege granted. Principle 1 rules out the middle option on paper, but high-rate adapters such as Zigbee or Matter will test whether the IPC budget holds; measure that before shipping.

## Sources

All URLs were opened on 2026-12-01.

1. https://analytics.home-assistant.io/current_data.json
2. https://analytics.home-assistant.io/custom_integrations.json
3. https://contributors.home-assistant.io/data/guides/public-data/
4. https://www.openhomefoundation.org/blog/the-first-of-many-our-2025-annual-report/
5. https://contributors.home-assistant.io/architecture/core/startup/
6. https://contributors.home-assistant.io/architecture/core/registries/
7. https://contributors.home-assistant.io/architecture/core/history/
8. https://contributors.home-assistant.io/architecture/connections/
9. https://contributors.home-assistant.io/core/integrations/config-entries/
10. https://contributors.home-assistant.io/core/integrations/manifest/
11. https://contributors.home-assistant.io/core/quality-scale/rules/
12. https://www.home-assistant.io/docs/quality_scale/
13. https://contributors.home-assistant.io/blog/2024/11/20/integration-quality-scale/
14. https://www.home-assistant.io/integrations/data.json
15. https://raw.githubusercontent.com/home-assistant/core/dev/homeassistant/generated/integrations.json
16. https://www.home-assistant.io/integrations/recorder/
17. https://www.home-assistant.io/docs/automation/yaml/
18. https://www.home-assistant.io/docs/configuration/
19. https://contributors.home-assistant.io/releases/how-it-works/
20. https://www.home-assistant.io/blog/categories/release-notes/
21. https://www.home-assistant.io/blog/2026/11/04/release-202611/
22. https://www.home-assistant.io/blog/2026/10/07/release-202610/
23. https://www.home-assistant.io/blog/2026/03/04/release-20263/
24. https://www.home-assistant.io/blog/2025/06/11/release-20256/
25. https://www.home-assistant.io/blog/2025/05/22/deprecating-core-and-supervised-installation-methods-and-32-bit-systems/
26. https://www.home-assistant.io/integrations/marketplace/
27. https://www.hacs.xyz/docs/marketplace/
28. https://github.com/home-assistant/core/issues/190450
29. https://github.com/home-assistant/core/issues/193669
30. https://github.com/home-assistant/core/issues/166255
31. https://github.com/home-assistant/core/issues/178314
32. https://github.com/home-assistant/core/issues/152422
33. https://contributors.home-assistant.io/core/internals/blocking-operations/
34. https://contributors.home-assistant.io/blog/2024/03/09/import_executor_default/
35. https://contributors.home-assistant.io/blog/2026/01/05/pyserial-asyncio-fast/
36. https://community.home-assistant.io/t/home-assistant-core-2026-10-0-2026-10-2-severe-bootstrap-timeouts-115-automations-unavailable-integrations-failing-possible-automatic-rollback-to-2026-9-4/1029277
37. https://community.home-assistant.io/t/home-assistant-restart-duration-on-raspberry-pi-4-haos/392470
38. https://community.home-assistant.io/t/running-with-very-large-databases/953475
39. https://community.home-assistant.io/t/wth-48-releases-a-year-a-plea-for-update-profiles/1031101
40. https://community.home-assistant.io/t/wth-please-continue-yaml-support/1035166
41. https://community.home-assistant.io/t/is-there-a-way-to-combine-ui-editing-with-split-automation-yaml-files/1027274
42. https://community.home-assistant.io/t/wth-are-you-forcing-naming-schemes-on-us/1031048
43. https://community.home-assistant.io/t/home-assistant-2026-11-broke-both-naming-and-automations-related-to-tp-link-tapo-cameras/1033423
44. https://neilturner.me.uk/2025/06/23/which-integrations-are-slowing-down-home-assistant/
45. https://szimnau.dk/en/blog/ha-recorder-database-optimization/
46. https://api.github.com/search/issues?q=repo:home-assistant/core+is:issue+is:open&per_page=1
47. https://api.github.com/search/issues?q=repo:home-assistant/core+is:issue+created:%3E=2026-01-01&per_page=1
48. https://api.github.com/search/issues?q=repo:home-assistant/core+is:pr+is:open&per_page=1
49. https://contributors.home-assistant.io/blog/2026/12/01/new-integrations-go-to-the-marketplace/
50. https://contributors.home-assistant.io/marketplace/how-it-works/
