# Rust home-automation and IoT-hub projects: a survey

## Summary

- Rust has no widely used home-automation hub. In a GitHub repository search for `home automation language:rust` sorted by stars on 2026-12-01, the highest-ranked general hub is houseflow at 190 stars [49], last committed 2023-01-15 [1]; Home Assistant has 92,629 stars and advertises 1,600+ integrations [32][34].
- Rust's adoption is in adapter-shaped code, not hubs: RuView (105,781 stars), the top hit for `iot language:rust`, is a WiFi-sensing platform with Home Assistant, Apple Home and Matter bridges [51][52]; the Govee-to-MQTT bridge has 1,509 stars [13] and the Tapo client 884, with 62,078 crates.io downloads [14][15]; the Matter and Zigbee stacks are active while every Rust hub stays small [1][19][21][22].
- The 2026 newcomers are architectural rather than popular: moli-os (141 stars, created 2026-10-09) is agent-first, with a human approval guard and 24 integrations [3]; Domus (3 stars, created 2026-10-09) already composes rs-matter as a Matter bridge [6][19].
- The incumbents validate the event-stream shape but not the vocabulary: Home Assistant runs an event bus and a state machine that integrations do not know about [33], while openHAB's Things, Channels, Items and Bridges show both the value and the cost of a fixed thing model [37].
- Licences are fragmented across the field, from GPL-3.0 (zigbee2mqtt, bifrost, houseflow) to EPL-2.0 (openHAB), MPL-2.0 (WebThings) and n8n's fair-code licence, so an adapter ecosystem needs a licence policy before third parties arrive [47][16][1][36][43][42].

## How it works

**Method and scope.** Three GitHub repository searches were run on 2026-12-01: `home automation language:rust` returned 141 repositories, `iot language:rust` returned 1,684, and the narrower `home automation server language:rust` returned only 12 [49][51][50]. Star counts and last-commit dates are GitHub's own, read the same day; download counts are crates.io all-time totals. Projects were selected for being hubs, or for showing an architecture worth studying; the long tail is single-house scripts and 0–3 star experiments such as Nidoo, dookie and HomeNodeServer [50]. Protocol details are covered by the Zigbee, Z-Wave, Matter and MQTT topic files; this survey stays at the level of the hub and its extension model.

**The Rust hub attempts.** The table lists the Rust projects found that present themselves as hubs, plus a few that come close enough to learn from.

| Project | What it is | Licence | Stars and activity | Note |
| --- | --- | --- | --- | --- |
| houseflow | Hub with HomeKit, a Google Smart Home crate, TOML config, accessory crates | GPL-3.0 | 190★, last commit 2023-01-15 [1] | Stopped; workspace splits api, cli, hub, server, config, types, a Google Smart Home crate and an accessory HAL [2] |
| moli-os | Agent-native hub, 24 integrations, MCP/SSE/REST, Svelte dashboard | Apache-2.0 | 141★, created 2026-10-09 [3] | Closest existing match to Totem's brief |
| homectl | Rust server plus React UI, MQTT, SQLite by default | MIT | 111★, created 2020-02-08 [4] | Longest-running; one maintainer |
| litehouse | Experimental HA replacement: WebAssembly plugins in any language, plugins may depend on plugins | none detected | 40★, created 2024-01-03, last push 2026-07-24 [12] | No licence file |
| dan | Automation DSL over MQTT topics | MIT | 35★, last commit 2025-03-03 [9] | A language, not a hub |
| home-automation-rs | Zigbee2MQTT to SQLite to Svelte | MIT | 25★ [7] | About 3 MB binary, 10–20 MB RAM |
| hard | Personal 1-Wire and PIR daemon | GPL-2.0 | 12★ [8] | PostgreSQL, InfluxDB, Rocket |
| IronNest | Ring, Alexa, TP-Link and Roku behind GPT-3.5 | MIT | 10★, created 2023-10-19, last commit 2026-12-01 [10] | Vendor-shaped; active, but the README still describes the 2023 setup |
| minihub | Entities, devices, areas, services, Leptos WASM UI | Apache-2.0 | 3★, created 2026-02-08 [5] | Integrations compiled in by design |
| Domus | Axum/Tokio, event bus, automation engine, Matter bridge | MIT | 3★, created 2026-10-09 [6] | Modern stack, rs-matter bridge |
| rust-iot-platform | Multi-protocol IoT platform: MQTT, WebSocket, TCP, CoAP | Apache-2.0 | 316★, last push 2025-10-14 [11] | Modular design, not a home model |

houseflow is the clearest cautionary tale. Its crate split is the one most Rust engineers would draw: a core hub, a separate API crate, a server, a CLI, shared types, and accessories behind a hardware-abstraction crate, with an accessory crate per device family [2]. It had HomeKit support, a Google Smart Home crate, and exactly one supported accessory, a Xiaomi Bluetooth thermometer [1][2]. No commits have landed on its default branch since January 2023 [1]. A good structure did not survive the integration long tail.

moli-os is the most interesting newcomer. It lists 24 integrations, supervises drivers so that a panicking one is restarted with backoff while the core stays up, keeps a journal of every write and a last-known-state cache restored with its original age, and holds agent commands in protected rooms until a human approves them [3]. Its stated design position is that agents configure, operate and write drivers but never sit in the real-time control loop, and that a visual automation does not run until a human validates that exact version [3]. It also publishes measured numbers against Home Assistant on the same machine: 6.1 MiB anonymous memory and a 17.5 MB image against 2.1 GiB and 2.3 GB, measured 2026-10-04 [3].

Domus shows what a new Rust hub looks like in late 2026: an Axum/Tokio server, an event bus feeding an automation engine, a logbook and a watchdog, one SQLite file, and a Matter bridge that runs rs-matter on its own thread [6]. minihub is the opposite bet: hexagonal architecture, integrations compiled into the binary, and an explicit non-goal of being a plugin marketplace [5]. home-automation-rs shows the footprint argument is real, running in about 3 MB of binary and 10–20 MB of RAM on a Pi Zero 2 W [7]. homectl is the pragmatic long-runner: warp, tokio, SeaORM and MQTT, SQLite by default with optional PostgreSQL [4]. Dan is not a hub at all but a small language whose programs set MQTT topics and run on a clock [9]. IronNest is active, with commits on 2026-11-30 and 2026-12-01 (both eufy lock work) and vendor crates for Ring, Roku, TP-Link, Tuya, Govee and eufy, though its README and source still target GPT-3.5-turbo-1106 [10]. rust-iot-platform is a multi-protocol IoT platform (MQTT, WebSocket, TCP, CoAP) rather than a home model [11]. litehouse is the most unusual bet: a small core whose plugins compile to WebAssembly from any supported language, where plugins may depend on other plugins, though its README says there is no reference implementation of that yet [12].

**Where Rust actually ships.** The projects with users are adapters and protocol stacks, not hubs.

| Project | What it is | Licence | Stars and activity | Note |
| --- | --- | --- | --- | --- |
| RuView | WiFi-CSI sensing platform; Home Assistant, Apple Home and Matter bridges | MIT | 105,781★, last commit 2026-11-25 on main, last push 2026-12-01 [52] | Top hit for `iot language:rust` [51]; sensing, not a hub |
| govee2mqtt | Govee devices to Home Assistant over MQTT | MIT | 1,509★, last push 2026-06-15 [13] | LAN first, then AWS IoT, then vendor API |
| tapo | TP-Link Tapo client (Rust, Python, MCP) | MIT | 884★; 62,078 downloads, 0.13.0 [14][15] | One vendor, many device classes |
| unfr0zen | Roots a Nest thermostat and exposes it over MQTT, Matter or Zigbee | GPL-3.0 | 174★, created 2026-10-26 [17] | Local control of a cloud device |
| hass-rs | Home Assistant websocket client | MIT | 72★ [18] | Consumes HA rather than replacing it |
| bifrost | Emulates a Hue bridge on top of Zigbee2MQTT | GPL-3.0 | 441★, last commit 2025-06-02 [16] | Adapter as a fake vendor bridge |
| rs-matter | Matter stack, no_std and no-alloc | Apache-2.0 | 620★; 0.5.1 on 2026-11-29; 25,063 downloads [19][20] | Active |
| zigbee-rs | Zigbee stack and cluster library | Apache-2.0 | 111★; crate 0.1.0 on 2026-09-08 [21] | Active |
| ziggurat | Host-side Zigbee; the radio runs OpenThread RCP firmware | Apache-2.0 | 77★, created 2025-03-11 [22] | Splits radio from stack |
| hap | HomeKit accessory protocol | MIT/Apache-2.0 | 0.1.0-pre.15, last release 2022-08-12; 38,307 downloads [23] | Stalled |
| rumqtt | MQTT client and broker | Apache-2.0 | 2,197★; rumqttc 10,628,913 downloads [24][25] | Transport is solved |
| zenoh | Pub/sub and query protocol | EPL-2.0/Apache-2.0 | 3,387★; 4,332,003 downloads, 1.10.2 [26][27] | Robotics and edge, not home |
| thin-edge.io | Edge agent framework with an MQTT/JSON extension boundary | Apache-2.0 | 289★ [28] | Extensions over MQTT and HTTP [29] |

RuView is the outlier in scale and in shape: the top hit for `iot language:rust` at 105,781 stars, it is a WiFi-sensing platform — presence, breathing and heart rate from ESP32 Channel State Information — that reaches Home Assistant over MQTT, Apple Home over a HAP-1.1 bridge and Matter controllers over a built-in bridge [51][52].

govee2mqtt is the strongest single example of principle 5 in production. It talks to Govee devices over the LAN where the device allows it, falls back to an undocumented AWS IoT interface for low-latency status, and falls back again to the vendor's Platform API, while presenting one Home Assistant MQTT surface [13]. The consumer cannot tell which transport produced a state. The same pattern appears in unfr0zen, which replaces Google's cloud for a Nest thermostat with local MQTT, Matter or Zigbee [17], and in bifrost, which is an adapter that impersonates a Hue bridge so that Zigbee2MQTT devices look like Hue devices to Hue clients [16].

The protocol layer is healthy. rs-matter ships a no_std, no-alloc Matter implementation at 0.5.1 [19][20]; Zigbee has two independent Rust stacks, zigbee-rs with its cluster library [21] and ziggurat, which moves all Zigbee processing to the host and treats the radio as an 802.15.4 pipe running OpenThread RCP firmware [22]. HomeKit is the exception: the hap crate's last release was 0.1.0-pre.15 in August 2022 [23]. MQTT and pub/sub transport are commodities, with rumqttc at 10.6 million downloads [25] and zenoh at 4.3 million [27]. Outside the home, Rust already has mature hubs in narrower domains: ChirpStack for LoRaWAN at 1,154 stars [30] and rmqtt as an MQTT broker at 1,081 stars [31].

**The incumbents.** The non-Rust field is where the users are, and its architectures are the ones Totem is reacting to.

| Project | Language | Licence | Stars and activity | Note |
| --- | --- | --- | --- | --- |
| Home Assistant | Python | Apache-2.0 | 92,629★; 1,600+ integrations; release 2026.11 on 2026-11-04 [32][34] | Event bus plus state machine [33] |
| openHAB | Java | EPL-2.0 | 1,168★ core repo [36] | Things, Channels, Items, Bridges [37] |
| ioBroker | JavaScript | MIT | 293★ controller [38] | Adapters run as supervised processes [38] |
| Node-RED | JavaScript | Apache-2.0 | 23,907★ [39] | A flow is a tab [40] |
| n8n | TypeScript | Sustainable Use License | 212,765★ [41] | Fair-code limits commercial use [42] |
| WebThings Gateway | JavaScript | MPL-2.0 | 2,643★ [43] | Web of Things gateway |
| Scrypted | TypeScript | varies by directory | 6,067★ [44] | Licence per directory |
| Frigate | Python | MIT | 38,103★ [45] | Camera NVR |
| C.A.F.E. | Python, TypeScript | MIT | 1,750★, created 2026-01-09 [46] | Visual flows compiled to native HA logic |
| zigbee2mqtt | JavaScript | GPL-3.0 | 15,861★ [47] | The de facto Zigbee bridge |
| ESPHome | C++/Python | MIT + GPLv3 | 12,218★ [48] | C++ runtime GPLv3, Python MIT |

Home Assistant's contributor documentation is explicit about the shape Totem also wants. An integration writes state, the state machine fires a state-changed event on the event bus, and the frontend, recorder and automations react; the docs' own summary is that none of these parts know about each other [33]. That is principle 3 with a state machine bolted on. The state machine is also where HA's fixed vocabulary lives: entities, devices and areas are registries in the core, and every integration is written against them [33].

openHAB carries the most useful prior art for things and stacking. Its documentation says Things need not be devices and can be a web service or any manageable source of information [37]; channels are linked to items, and a Bridge is a special Thing that must be added before the Things behind it can be reached [37]. ioBroker is the process-isolation model: a controller owns configuration and supervises all adapter processes [38]. Node-RED defines a flow as a tab in the editor, while also using the word informally for a set of connected nodes [40]. n8n's Sustainable Use License allows internal business, personal or non-commercial use, free redistribution only for non-commercial purposes, and requires its notices to stay intact [42]. WebThings is a Web of Things gateway under MPL-2.0 [43]. Scrypted varies its licence by directory [44]. ESPHome splits its licence: the C++ runtime is GPLv3 and the Python code is MIT [48].

C.A.F.E. is the non-Rust newcomer worth naming. Created in January 2026 and already at 1,750 stars, it is a visual flow editor that transpiles diagrams into native Home Assistant logic instead of running an external engine [46]. It is the opposite architectural choice from Node-RED: the flow is an editing format that compiles away, not a runtime that owns the automation.

**Scale.** The gap is integration count, not language. Home Assistant advertises 1,600+ integrations [34]; moli-os, the broadest Rust newcomer, lists 24 [3]. Stars for hubs follow the same curve: 92,629 for Home Assistant [32] against 190 for the best-starred Rust hub [1]. A GitHub search for `home automation server language:rust` returns 12 repositories in total [50].

## What it means for Totem

**Adapters.** Every Rust project with real adoption is adapter-shaped: a vendor bridge, a protocol stack, a client for someone else's hub. The hub is the part nobody has carried to scale in Rust, and the reason is visible in houseflow: a clean core plus one accessory does not attract users, and a hub without integrations has nothing to route [1][2]. Totem's adapter-first rule is correct, but the survey suggests the first adapters should be the ones users already search for, not a demonstration device.

**Stacking.** openHAB's Bridge is mainstream proof of principle 2: a Thing that grants access to other Things, with its own configuration and authentication [37]. Domus's Matter bridge [6], ziggurat's radio-versus-stack split [22] and litehouse's WebAssembly plugins that may depend on other plugins [12] are further shapes of the same idea. The warning is vocabulary: openHAB allows Things that are not devices, but it introduces them as "entities that can physically be added to a system" [37], so anyone arriving from openHAB will read Totem's thing as a device unless the docs are explicit.

**Events.** Home Assistant's bus plus state machine is the closest validation of principle 3 [33]. It also shows the cost of putting state in the core: every integration speaks entities, devices and areas, and the vocabulary is public API. Totem can keep the bus and move state into a storage adapter, with moli-os's journal [3] and Domus's logbook [6] as examples of state as a projection rather than a core noun.

**Flows.** Node-RED already owns the word for a container [40]; Totem uses it for wiring. That collision will cost documentation time. C.A.F.E. shows a flow editor can compile to the platform's own primitives and leave no runtime behind [46]; Dan shows the other extreme, a DSL that owns the automation and speaks MQTT topics directly [9]. thin-edge shows the extension boundary as MQTT plus a JSON API, which lets extensions be written in any language [29].

**Things.** openHAB explicitly allows things that are not devices [37], WebThings builds on the Web of Things [43], and minihub's entity/device/area model is the fixed taxonomy Totem rejects [5]. The prior art supports "a thing with parameters", and it also shows that every incumbent that baked device classes into its core now carries them in its public API [33][37].

**Push and pull.** govee2mqtt hides LAN push, AWS IoT push and cloud polling behind one MQTT surface [13]. That is principle 5 working in production, and it is the pattern an adapter author will expect: the transport is the adapter's problem, never the flow's.

**Agent-first.** moli-os is the only hub found that treats agents as primary operators: agents write drivers, never enter the real-time loop, and their commands wait for a human in protected rooms [3]. Home Assistant's MCP Server integration exposes its AI tools to an AI app, but the interface is still HA's entity model [35]. Totem's opening is the stream plus grants plus an audit trail, not a chat panel.

## Design implications

1. Keep protocol crates out of the core. rs-matter, zigbee-rs and rumqttc are libraries an adapter depends on, never the core [19][21][24]. RULES.md already forbids a core dependency on an adapter crate; add the mirror check that no protocol crate appears in the core's dependency tree.
2. Make ownership explicit in the adapter manifest. openHAB's Bridge is a Thing that reaches other Things [37], so Totem's parent adapter should declare child slots and the maximum grants a child may hold, enforced at install time rather than described in prose.
3. Copy the bus, not the taxonomy. A bus plus a state projection is proven [33]; entities, devices and areas are not. State belongs to storage adapters, and clients read it as a view.
4. Supervise each adapter individually. moli-os restarts panicking drivers with backoff [3] and ioBroker isolates adapters as processes [38]. Default to in-process supervision; if isolation is needed, make the out-of-process host itself an adapter.
5. Flows are data and editors are clients. If Totem ships an editor, compile it to routes the way C.A.F.E. compiles to native HA logic [46], and reserve "flow" for wiring rather than for a container [40].
6. Publish footprint as a test. moli-os publishes memory and image size [3] and home-automation-rs runs in 10–20 MB [7]. Make a Pi Zero 2 W-class target a CI check, not a claim.
7. Fix the core licence and the adapter licence policy before third parties arrive. GPL-3.0 adapters such as bifrost and zigbee2mqtt cannot be linked into a permissive binary distribution without changing its terms [16][47]; process isolation changes that analysis. State which adapter licences are accepted in-process.
8. Ship the Home Assistant bridge early and translate at the boundary. 1,600+ integrations will not be matched [34], so the bridge is the migration path; mapping HA entities into Totem things at the adapter keeps HA's vocabulary out of the core.

## Open questions

1. **Core licence.** None of the repository documents read for this survey states a licence. Options: Apache-2.0 (patent grant; used by Home Assistant, rs-matter and zigbee-rs), MIT (simplest; most of the small Rust hubs), MPL-2.0 (file-level copyleft; WebThings' choice). Apache-2.0 for the core is the recommendation.
2. **Rust-only adapters, or a wire protocol?** thin-edge lets extensions be any language over MQTT and JSON [29]; Totem's grant and sandbox model is easier to enforce in-process. Options: Rust SDK only, or Rust first with a documented wire protocol later. Rust only for v1, with a manifest designed so a wire boundary can be added without changing it, is the recommendation.
3. **In-process or isolated adapters?** Options: all in-process (moli-os [3]), all processes (ioBroker [38]), or in-process by default with an optional host. The third is the recommendation, with isolation required before any third-party adapter marketplace.
4. **Matter controller or bridge only?** Domus uses rs-matter as a bridge [6][19], which is a different scope from being a controller. Bridge-only for v1 is the recommendation.
5. **Does the Home Assistant bridge mirror HA's model or translate it?** Options: one-to-one mapping (fast, leaks HA's vocabulary into every flow) or translation into Totem schemas (slower, keeps the core clean). Translation is the recommendation, with the bridge adapter owning the mapping table.

## Sources

1. https://github.com/gbaranski/houseflow
2. https://raw.githubusercontent.com/gbaranski/houseflow/HEAD/Cargo.toml
3. https://github.com/rudy-io/moli-os
4. https://github.com/FruitieX/homectl
5. https://github.com/jdrouet/minihub
6. https://github.com/aiyu-ayaan/Domus
7. https://github.com/scaraude/home-automation-rs
8. https://github.com/manio/hard
9. https://github.com/nathanielc/dan
10. https://github.com/jiyuu-jin/IronNest
11. https://github.com/iot-ecology/rust-iot-platform
12. https://github.com/arlyon/litehouse
13. https://github.com/wez/govee2mqtt
14. https://github.com/mihai-dinculescu/tapo
15. https://crates.io/crates/tapo
16. https://github.com/chrivers/bifrost
17. https://github.com/unfr0zen/unfr0zen
18. https://github.com/danrusei/hass-rs
19. https://github.com/project-chip/rs-matter
20. https://crates.io/crates/rs-matter
21. https://github.com/zigbee-rs/zigbee-rs
22. https://github.com/zigpy/ziggurat
23. https://crates.io/crates/hap
24. https://github.com/bytebeamio/rumqtt
25. https://crates.io/crates/rumqttc
26. https://github.com/eclipse-zenoh/zenoh
27. https://crates.io/crates/zenoh
28. https://github.com/thin-edge/thin-edge.io
29. https://thin-edge.github.io/thin-edge.io/
30. https://github.com/chirpstack/chirpstack
31. https://github.com/rmqtt/rmqtt
32. https://github.com/home-assistant/core
33. https://developers.home-assistant.io/docs/architecture/core
34. https://www.home-assistant.io/
35. https://www.home-assistant.io/integrations/mcp_server/
36. https://github.com/openhab/openhab-core
37. https://www.openhab.org/docs/concepts/things.html
38. https://github.com/ioBroker/ioBroker.js-controller
39. https://github.com/node-red/node-red
40. https://nodered.org/docs/user-guide/concepts
41. https://github.com/n8n-io/n8n
42. https://docs.n8n.io/sustainable-use-license/
43. https://github.com/WebThingsIO/gateway
44. https://github.com/koush/Scrypted
45. https://github.com/blakeblackshear/frigate
46. https://github.com/FezVrasta/cafe-hass
47. https://github.com/Koenkk/zigbee2mqtt
48. https://github.com/esphome/esphome
49. https://github.com/search?q=home+automation+language%3Arust&type=repositories&s=stars&o=desc
50. https://github.com/search?q=home+automation+server+language%3Arust&type=repositories&s=stars&o=desc
51. https://github.com/search?q=iot+language%3Arust&type=repositories&s=stars&o=desc
52. https://github.com/ruvnet/RuView
