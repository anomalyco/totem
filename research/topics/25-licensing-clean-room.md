# Licences of the studied projects, and what Totem may reuse

## Summary

- Most of the projects we study are permissive: Home Assistant and its frontend, Node-RED and the Matter SDK are Apache-2.0 [10][11][33][45]; zigbee-herdsman, its converters, Z-Wave JS and ioBroker's controller are MIT [24][25][27][37]; OpenThread is BSD-3-Clause [47]. Permissive means we may link, copy, port and ship them, provided notices travel and, for Apache-2.0, modified files say they were changed [1][2].
- The stacks we most want to learn from are the exception: Zigbee2MQTT and zigpy are GPL-3.0 [22][23], openHAB is EPL-2.0 [29][30], and Zabbix has been AGPL-3.0 since 7.0, released 4 June 2024 [31][32]. GPL-3.0 and AGPL-3.0 code can only travel inside a work that carries the same licence, but EPL-2.0 is file-scoped: openHAB's files stay EPL with their source offered, and the rest of the work may be licensed differently [4][5].
- That maps onto the architecture rather than fighting it. A copyleft adapter can stay a separate program behind the bus, which is how the core stays a separate work. In-process loading, by dylib or WASM, is where the licences actually collide.
- Hosting unmodified Home Assistant integrations is legally possible, because HA is Apache-2.0, but it is a technical commitment: integrations are Python modules that receive HA's own `hass` object and install pinned PyPI packages before they load [12][13]. The ones we care about most pull GPL-3.0 code — ZHA requires zigpy [18][19][21][22] — so whoever distributes that environment inherits the obligation.
- n8n is source-available, not open source: it may sit behind the scenes only where users cannot build or configure workflows, and it may not be forked into an automation product or white-labelled [34][35]. Totem's premise is that users and agents author flows, so n8n cannot be the engine, and for the copyleft projects clean room is the only way to study them safely.

## How it works

Licence identifiers and versions were checked against each project's own licence file or repository metadata on 2026-12-01; Home Assistant was at 2026.11.3 on PyPI that day [17]. The table is a snapshot.

### The map

| Project | Licence | What it means for reuse | Source |
| --- | --- | --- | --- |
| home-assistant/core | Apache-2.0 | Notices and change notices; no copyleft on our work | [10] |
| home-assistant/frontend | Apache-2.0 | Same terms | [11] |
| Koenkk/zigbee2mqtt | GPL-3.0 | Shipping its code makes the combined work GPL-3.0 | [23] |
| Koenkk/zigbee-herdsman | MIT | Usable in a product with the notice | [24] |
| zigbee-herdsman-converters | MIT | Device definitions; notice only | [25][26] |
| zigpy/zigpy | GPL-3.0 | ZHA's Zigbee engine; code in our work makes it GPL | [21][22] |
| HA `zha` component | Apache-2.0 | But requires zha, zha-quirks and zigpy | [18][19][20] |
| zwave-js/node-zwave-js | MIT | Usable with the notice | [27] |
| esphome/esphome | MIT + GPL-3.0 | Python tooling MIT, C/C++ runtime GPL-3.0 | [28] |
| openhab/openhab-core | EPL-2.0 | EPL parts stay EPL; source on distribution | [29] |
| openhab/openhab-addons | EPL-2.0 | Same | [30] |
| zabbix/zabbix | AGPL-3.0 | Network source offer for modified versions | [31][32] |
| node-red/node-red | Apache-2.0 | Notices and change notices | [33] |
| n8n-io/n8n | SUL-1.0 | Source-available; internal and non-commercial use | [34][36] |
| ioBroker js-controller | MIT | Adapters vary: zigbee MIT, hue Apache-2.0 | [37][38][39] |
| Homey Apps SDK | ISC | Apps are store bundles that run on Homey | [40][41][43][44] |
| project-chip/connectedhomeip | Apache-2.0 | Carry the NOTICE; certification is separate | [45][46] |
| openthread/openthread | BSD-3-Clause | Attribution, no endorsement | [47] |

Two caveats on the table. GitHub and PyPI report a single identifier per project; whether a GPL project is "only" or "or later" is set by its file headers, and I did not audit every file. And a repository's licence covers that repository, not the packages it installs at runtime — which is the whole problem with Home Assistant integrations, below.

### Permissive licences: what reuse actually costs

Apache-2.0 lets us use, modify and redistribute the code, including inside a differently licensed product, on four conditions: give recipients a copy of the licence, mark modified files as changed, keep the copyright, patent, trademark and attribution notices, and reproduce the contents of any NOTICE file [1]. It also grants a patent licence that terminates if we sue over the work, and it grants no rights to the licensor's trademarks [1]. MIT is the same idea with one condition, that the copyright and permission notice travel with copies [2]. BSD-3-Clause adds a clause against using the authors' names to endorse our product [47].

Permissive code can be taken into a GPL-3.0 work, but not the other way round: Apache-2.0 is compatible with GPLv3 and not with GPLv2 [3].

The Apache Software Foundation's own policy is a useful conservative yardstick: it treats MIT, BSD and Apache-2.0 as safe to include, EPL-2.0 as acceptable only in binary form with labelling, and every GPL and AGPL variant as unacceptable in an Apache-licensed product [4]. That is ASF policy, not law, but it is the reading most likely to survive review.

ESPHome is a special case worth knowing: its licence splits by file type, with the C and C++ runtime under GPL-3.0 and the Python tooling and everything else under MIT [28]. So an ESPHome-compatible compiler or dashboard is MIT territory, while generated firmware that embeds the runtime is GPL-3.0.

### Weak copyleft: openHAB's EPL-2.0

EPL-2.0 is weak copyleft, scoped to the files that carry it [4]. Source distributed under it must be made available under the EPL, with a copy of the agreement, unless the program is combined in separate files under a "Secondary License" — GPLv2 or any later version — and the initial contributor attached the notice in Exhibit A, in which case it may be made available under that secondary licence [5]. The definitions matter: "Modified Works" are changes to the EPL code, and explicitly do not include files that contain only declarations, interfaces or types in order to link to or bind by name to the program [5]. A module that is not a derivative work does not have to be published [6], and the Eclipse Foundation rejects the idea that linking to EPL code automatically makes your program a derivative work [6].

On GPL compatibility the EPL 1.0 FAQ is blunt: EPL 1.0 and GPL are incompatible wherever the result is a derivative work or a work based on the GPL code, and it records the FSF position that linking alone is enough to create one [6]. EPL 2.0 added the secondary-licence route above, but whether openHAB's files carry the Exhibit A notice was not checked, so the conservative assumption is that openHAB is EPL-only.

### Strong copyleft: GPL-3.0 and AGPL-3.0

GPLv3 requires that a work based on the program be licensed as a whole under GPLv3, and that object-code distribution carry the corresponding source [7]. It does allow an "aggregate": a compilation of the covered work with other separate and independent works that are not by their nature extensions of it and are not combined with it to form a larger program; including the covered work in an aggregate does not put the other parts under the licence [7]. That clause is what a separate-process adapter relies on, and it turns entirely on whether the two parts form one larger program.

AGPL-3.0 adds the network clause: if you modify the program and let users interact with it remotely, you must offer them the corresponding source [8]. Zabbix moved from GPLv2 to AGPLv3 with version 7.0, released 4 June 2024 [31][32]; older Zabbix is GPLv2, which is not compatible with Apache-2.0 [3].

The FSF's view, as recorded by the Eclipse Foundation, is that linking to GPL code creates a derivative work [6]. The conservative route is to treat any in-process link, including a Python import or a dynamically loaded library, as combining. We found no ruling on a process-separated arrangement like Totem's (unverified), so the process boundary is a risk reduction, not a proof.

### Source-available and platform SDKs

n8n is the clearest case of a licence that is not open source. Its Sustainable Use License allows use and modification for internal business purposes or non-commercial use, allows distribution only free of charge for non-commercial purposes, and leaves non-main branches unlicensed [34]. The project's FAQ draws the line: n8n may run behind the scenes in your own product where users trigger automations you built, but not where external users build or configure their own workflows, and not as a fork launched as your own automation product or a white-labelled copy [35]. SPDX records SUL-1.0 as "a source available license with restrictions on use" [36]. Totem's premise is the excluded case, so n8n cannot be the engine; it is also the project where reading the source while designing a competitor is least defensible, because the licence restricts use rather than copying.

Homey is a platform SDK, not a code source. Apps are Node.js or Python bundles distributed through the Homey App Store and run locally on Homey [40][41], the CLI and type definitions are published under ISC [43][44], and the store guidelines require permission and credit before using another developer's code [42]. Neither the apps nor the SDK is a source of code for Totem; Homey is a reference for what an app platform expects.

### What link, reuse, port and learn mean

| Licence | Link in-process | Copy code | Port or translate | Learn from |
| --- | --- | --- | --- | --- |
| Apache-2.0 | Yes, keep notices and NOTICE | Yes, same conditions | Yes, result stays Apache-2.0 | Yes |
| MIT / BSD-3 / ISC | Yes, keep the notice | Yes, keep the notice | Yes | Yes |
| EPL-2.0 | Yes, if EPL parts stay EPL and source is offered | Yes, result is EPL | Yes, result is EPL | Yes |
| GPL-3.0 | Only if the whole combined work is GPL-3.0 | Yes, result is GPL-3.0 | Yes, result is GPL-3.0 | Yes |
| AGPL-3.0 | As GPL, plus the network source offer | Yes, result is AGPL-3.0 | Yes, result is AGPL-3.0 | Yes |
| SUL-1.0 | No, not for a product we offer to others | No | No | Public documentation only |
| Homey store apps | No | No | No | Behaviour only |

"Port" deserves its own warning. Copyright protects the expression in a program, not its functionality, so a specification of what a program does is not an infringement [9]. But rewriting code you have read, even in another language and even until none of the original text remains, can still produce a derivative work; the standard reference describes piecewise reimplementation as infringement risk rather than an escape from it [9]. Porting zigpy to Rust would not make it permissive. Reimplementing the Zigbee protocol from public specifications is a different activity, and the safe one.

### Running a clean-room process

The repo rule is stronger than any licence here: PRINCIPLES.md says never copy code, whatever its licence. The clean-room method exists to make that rule checkable, not just sincere. Its classical form has two teams: one studies the original and writes a functional specification, the other implements from the specification without seeing the original, and a lawyer reviews the specification for protected expression [9]. The point is not etiquette; it is that copying can be unconscious, and having seen the source is enough to make similarity suspicious [9].

For Totem, in the order it happens:

1. **Licence gate before reading.** Record project, version, SPDX identifier and what the table above permits. If the answer is "learn from documentation only", no one opens the source, including in an agent prompt.
2. **Specification team.** Reads source and docs, writes behaviour in Totem's vocabulary — adapter lifecycle, schemas, events, failure modes — with no copied identifiers except protocol and specification names. For GPL and AGPL projects, a lawyer reviews the specification before implementation starts [9].
3. **Implementation team.** Source-blind: gets the specification and public protocol documentation only. No checkout, no bookmarks, no pasted source in a prompt or context file.
4. **Provenance record.** Every research file lists the URLs it opened, which is already a repo rule. Every adapter carries a short source note: what was studied, what was read, what was not, and who signed it off.
5. **Similarity review.** Before merge, a reviewer who did not write the code compares structure, naming and comments against the studied project and records the result. This is also the check that catches a model reproducing training data.
6. **Keep the record.** Clean room is evidence of independent creation, not immunity. If it is not written down, it did not happen.

The cost is real: two people instead of one, and a specification that has to be good enough to implement from. It is worth it for the projects whose behaviour we must reproduce and cannot licence — Zigbee above all — not for the permissive ones, where attribution is cheaper than a clean room.

### Can Totem host unmodified Home Assistant integrations?

Mechanically, an integration is a Python package in `homeassistant/components/<domain>` or in the config directory's `custom_components/<domain>`, with a `manifest.json` that HA reads before loading any code [12][14]. Its entry point receives HA's `hass` object and one config entry at a time, and it imports from `homeassistant.*` [13]. Its manifest lists PyPI requirements pinned to exact versions, and HA installs them before loading the integration; if installation fails, the integration does not load [12]. The WebSocket API at `/api/websocket` is HA's main API and streams changes; a REST API exists alongside it [15][16].

That gives three routes, with different licence positions.

| Route | What runs | Licence position | Limits |
| --- | --- | --- | --- |
| A. Bridge to a running HA | A Totem adapter speaks HA's WebSocket and REST APIs | No HA code in Totem; HA stays the user's own installation | Needs HA installed and running; exposes HA's entity model, not raw integration events; two systems to keep alive |
| B. Host HA's Python package | Totem supervises a Python process running `homeassistant` with selected integrations | HA code is Apache-2.0, so notices and change notices; each integration's requirements bring their own licences | Needs HA's runtime around it; ZHA pulls GPL-3.0 zigpy; whoever conveys the environment must comply |
| C. Reimplement natively | Our own adapter per device family | Ours, under our licence | Slow; only worth it where A and B fail |

Route A is the only one where Totem ships no third-party code at all, and it is the half of the original brief's compatibility bridge that talks to an existing HA instance. It is also the weakest technically: the adapter sees HA's state machine, entity registry and service calls, so it inherits HA's model of a device rather than the device's own events.

Route B is what people usually mean by "hosting unmodified integrations". It is legally possible: HA itself is Apache-2.0 and may be run, modified and redistributed with notices [10]. The licence problem is one level down. ZHA's manifest requires `zha` and `zha-quirks` [18]; both are Apache-2.0 [19][20], but the `zha` package requires `zigpy`, which is GPL-3.0 [19][21][22]. A Totem distribution that bundles that environment contains GPL-3.0 code, and under the reading above the combined work must be licensed as a whole under GPLv3 [7]. HA avoids the question by installing requirements on the user's machine at setup time rather than vendoring them [12]; a Totem HA host could do the same, but that is a decision about distribution, not a technicality.

Route C is the only one that produces a native adapter, and the only one that needs the clean-room process.

Custom integrations make it worse: they live in `custom_components` and may override a built-in of the same name [14], and their licence is whatever their author granted; some grant nothing at all, which leaves no permission to redistribute.

## What it means for Totem

**Adapters.** A licence is a property of an adapter, like its grants. It belongs in the manifest next to the schemas and capabilities, and the registry should show it before install. Built-in adapters assembled from permissive code carry notices; adapters built around GPL or AGPL code ship as their own program with their own licence file. The core stays clean because it never links them.

**Stacking.** Licences inherit downwards the way grants do. A GPL adapter that loads child adapters in its own process is one program with its children, so the children cannot be more permissive than the parent distribution. That is the same monotonic rule already proposed for grants, applied to code instead of permission.

**Flows.** A flow is data — routes plus a transform — so wiring a GPL adapter to a permissive one is not a licensing act; the adapters stay separate programs and the events cross the bus. The flow engine itself is different: n8n's licence allows it behind the scenes only where users cannot build or configure workflows [35], which is the opposite of Totem's premise. The engine has to be designed from our primitives and public documentation.

**Events and things.** Schemas describe function, not expression, so modelling a bulb or a car in our own vocabulary is not copying. Two adapters may expose the same physical device — the HA bridge and a native adapter — as separate things with different licences, which the path model already allows. Where a schema mirrors a published specification, the names come from the specification and the implementation is ours.

**Storage.** Principle 8 says the core stores nothing and storage is an adapter. That is a licensing convenience as well: history and storage arrive as adapters with their own licences, instead of as core code we would have to license for everyone.

## Design implications

1. **Licence the core Apache-2.0.** Apache-2.0 code can be taken into GPLv3 works [3], which matters for adapters that must be GPL, and it carries a patent grant [1]; it is also the licence HA, Node-RED and the Matter SDK already use, which keeps contribution terms familiar. Decide it with the founders and add `LICENSE` and `NOTICE` at the root before any code lands.
2. **Add four fields to every adapter manifest:** `license` (SPDX identifier), `source` (upstream URL), `notices` (files to carry) and `license_class` (permissive, weak-copyleft, strong-copyleft, source-available, proprietary). RULES.md says CI rejects an adapter without a manifest carrying schemas, grants and sandbox capabilities once code starts; this extends that check to the licence fields.
3. **Let `license_class` decide how an adapter may run.** Only permissive adapters may load in-process. Weak and strong copyleft adapters run out of process and ship as their own distribution, with their own licence and source offer.
4. **Make the boundary real.** No dylib, no static link and no WASM for copyleft adapters; the only interface is the documented bus protocol. A process boundary that shares memory or serialises internal structures invites the argument that it is one program.
5. **Give every adapter a source note.** A short file recording what was studied, what was read, and who confirmed the clean-room rule was followed. Add it to the PR template, so the answer is never "we think it was fine".
6. **Keep the flow engine out of n8n.** Its licence permits an embedded copy only where users cannot author workflows [35], which is not Totem. Design from public docs and our own primitives; do not read the source while designing it. If a flow node ever needs to run user JavaScript, that is the user's code in a sandbox, not a place to vendor an engine.
7. **Ship the HA bridge as route A first.** Use HA's WebSocket API, keep HA as a separate installation, and let it manage its own dependencies. Treat route B as a separate, explicitly GPL-aware distribution, and never bundle custom integrations.
8. **Prefer dependencies to vendoring for permissive data.** zigbee-herdsman-converters, Z-Wave JS device files and OpenThread are MIT or BSD; depending on them keeps attribution and updates in one place, while copying them into our tree would break the repo's own no-copy rule.
9. **Use protocol names, not project marks.** Apache-2.0 grants no trademark rights [1], and Homey's store guidelines show how seriously app platforms treat other developers' code [42]. Adapter names should describe the protocol or the product, not borrow the studied project's brand.
10. **Treat certification as a separate track.** Matter's SDK is Apache-2.0 [45], but its specification is obtained from the CSA [46] and certification is not granted by the licence; Thread certification is what buys the logo licence and the IPR [48]. Defer both until there is hardware.

## Open questions

1. **Core licence: Apache-2.0 or MIT?** Apache-2.0 is the recommendation: patent grant [1], GPLv3 compatibility [3], and the same licence as HA and Node-RED. MIT is simpler but gives up the patent language. Founders decide.
2. **Zigbee strategy.** Options: a native clean-room stack, a wrapper around zigbee-herdsman (MIT [24]) running in a Node sidecar, an out-of-process Zigbee2MQTT adapter (GPL [23]), or route A through HA. Recommendation: the zigbee-herdsman sidecar first — MIT, no copyleft, and the converter library comes with it — then a native stack for the coordinator protocol once the adapter API is stable.
3. **Is an in-process WASM component "linking"?** Unsettled. Recommendation: treat it as linking and keep copyleft adapters out of the WASM runtime until counsel says otherwise.
4. **Do we accept AGPL adapters at all?** Zabbix is the case. Options: refuse them, or accept them out of process with the source offer handled by the adapter's own distribution. Recommendation: accept, unmodified and out of process.
5. **How does the HA host distribute Python packages?** Options: install at runtime on the user's machine, as HA does [12], or ship a bundled environment. Recommendation: runtime install, and a legal review before any bundle ships.
6. **Who signs off clean-room specifications?** Options: a founder, an external lawyer for the copyleft projects only, or a reviewer role. Recommendation: a named reviewer for every adapter, plus a lawyer for the GPL and AGPL specifications (Zigbee, Zabbix).
7. **What licence does this repository have today?** There is no licence file at the root, which leaves the research all rights reserved by default. Recommendation: settle question 1 before the first public release and state it in the README.
8. **Do we certify Matter or Thread?** The cost and membership terms were not verified here. Recommendation: defer until a hardware product exists; the SDK licence does not require it.

## Sources

1. https://www.apache.org/licenses/LICENSE-2.0
2. https://opensource.org/license/mit
3. https://www.apache.org/foundation/license-faq.html
4. https://www.apache.org/legal/resolved.html
5. https://www.eclipse.org/org/documents/epl-2.0/EPL-2.0.txt
6. https://www.eclipse.org/legal/eplfaq.php
7. https://opensource.org/license/gpl-3-0
8. https://opensource.org/license/agpl-3-0
9. https://digital-law-online.info/lpdi1.0/treatise27.html
10. https://raw.githubusercontent.com/home-assistant/core/dev/LICENSE.md
11. https://api.github.com/repos/home-assistant/frontend
12. https://developers.home-assistant.io/docs/creating_integration_manifest
13. https://developers.home-assistant.io/docs/config_entries_index
14. https://developers.home-assistant.io/docs/creating_integration_file_structure
15. https://developers.home-assistant.io/docs/api/websocket
16. https://developers.home-assistant.io/docs/api/rest/
17. https://pypi.org/pypi/homeassistant/json
18. https://raw.githubusercontent.com/home-assistant/core/dev/homeassistant/components/zha/manifest.json
19. https://pypi.org/pypi/zha/json
20. https://pypi.org/pypi/zha-quirks/json
21. https://pypi.org/pypi/zigpy/json
22. https://raw.githubusercontent.com/zigpy/zigpy/dev/LICENSE
23. https://raw.githubusercontent.com/Koenkk/zigbee2mqtt/master/LICENSE
24. https://api.github.com/repos/Koenkk/zigbee-herdsman
25. https://api.github.com/repos/Koenkk/zigbee-herdsman-converters
26. https://raw.githubusercontent.com/Koenkk/zigbee-herdsman-converters/master/README.md
27. https://api.github.com/repos/zwave-js/node-zwave-js
28. https://raw.githubusercontent.com/esphome/esphome/dev/LICENSE
29. https://api.github.com/repos/openhab/openhab-core
30. https://api.github.com/repos/openhab/openhab-addons
31. https://www.zabbix.com/rn/rn7.0.0
32. https://www.zabbix.com/documentation/7.0/en/manual/introduction/whatsnew700
33. https://api.github.com/repos/node-red/node-red
34. https://raw.githubusercontent.com/n8n-io/n8n/master/LICENSE.md
35. https://docs.n8n.io/n8n-community-license/community-license/license-faq.md
36. https://spdx.org/licenses/SUL-1.0.html
37. https://api.github.com/repos/ioBroker/ioBroker.js-controller
38. https://registry.npmjs.org/iobroker.zigbee/latest
39. https://registry.npmjs.org/iobroker.hue/latest
40. https://apps.developer.homey.app/
41. https://apps.developer.homey.app/the-basics/app/manifest.md
42. https://apps.developer.homey.app/app-store/guidelines.md
43. https://registry.npmjs.org/homey/latest
44. https://registry.npmjs.org/homey-apps-sdk-v3-types/latest
45. https://raw.githubusercontent.com/project-chip/connectedhomeip/master/LICENSE
46. https://raw.githubusercontent.com/project-chip/connectedhomeip/master/README.md
47. https://raw.githubusercontent.com/openthread/openthread/main/LICENSE
48. https://www.threadgroup.org/What-is-Thread/Certification
