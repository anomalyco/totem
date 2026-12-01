# Legal questions: copyleft across process and wasm boundaries, hosting GPL components, and clean-room HomeKit

## Summary

*Research, not legal advice. Everything below that goes past the licence text is interpretation, and the points that need counsel are marked.*

- No statute, and no court decision I could find, settles whether a GPL or AGPL program and the code that drives it across a process boundary are one work. GPLv3 defines "based on" by reference to copyright, so the licence only says what follows if they are; the FSF FAQ is the steward's interpretation, and it leaves the line to judges [1][4].
- The FSF's test is mechanism plus semantics: one executable or dynamic linking is combining, shared memory with complex structures is "pretty much equivalent to dynamic linking", and pipes, sockets and argv normally mean separate programs unless what crosses them is intimate [3][4][5]. Containers change nothing [6].
- I found no FSF statement and no court decision on WebAssembly. The Linux Foundation's 2022 wasm compliance report says derivative-work status depends on which functions a module imports and exports and how tightly they are coupled, and refuses a blanket answer [12].
- The two host targets split cleanly on licence: Zigbee2MQTT is GPL-3.0 but its converter library is MIT, and Home Assistant is Apache-2.0 but ZHA pulls in GPL-3.0 zigpy. The risk is what is loaded into whose process, not the protocol [18][19][21][22][23][24].
- Apple allows commercial HomeKit accessories only through MFi and publishes an Apache-2.0 ADK for non-commercial prototyping [28][30][32]. A clean-room HAP implementation is defensible on copyright grounds in the EU and the US [16][17] but leaves patent, trademark and contract risk untouched, and Matter is the open route [28][35].

## How it works

### What the licences actually require

GPLv3 grants permission to copy, modify and distribute a program on conditions. Its definitions do the work: a "covered work" is the Program or a work based on it, and "based on" means a modified version, which §0 defines as copying or adapting the work "in a fashion requiring copyright permission" [1]. The licence therefore cannot decide on its own whether Totem and an adapter are one work; copyright law does. If they are one work, §5(c) requires the entire work, as a whole, to be licensed under GPLv3 to anyone who receives a copy [1].

Two more definitions matter for anything network-facing. "Convey" means propagation that enables other parties to make or receive copies, and "mere interaction with a user through a computer network, with no transfer of a copy, is not conveying" [1]. That is why running GPL code as a service does not by itself trigger source obligations, and why the FSF FAQ can say that merely running a copy requires nothing [10]. AGPLv3 closes that gap for modified versions only: §13 requires a modified version that supports remote interaction to offer its Corresponding Source to all users interacting with it remotely [2], and the FSF reads that as a program "expressly designed to accept user requests and send responses over a network", not one that merely happens to run on a server [9]. An unmodified AGPL program served over a network triggers nothing under §13.

Neither licence defines "linking" as a term of scope: both mention it only in §13's cross-licensing clause, which gives permission to "link or combine" a covered work with a work under the other licence, and in §1's Corresponding Source definition, which includes the source code for "dynamically linked subprograms" the work is specifically designed to require [1][2]. It is shorthand from the FSF FAQ, and the FAQ's answer is an interpretation of what makes one work, not a term of the licence [3].

### The FSF's test: mechanism and semantics

| Mechanism | FSF's stated view | Source |
| --- | --- | --- |
| Same executable file | "definitely combined in one program" | [4] |
| Static or dynamic linking | "making a combined work based on the GPL covered work" | [5] |
| Shared memory carrying complex structures | "pretty much equivalent to dynamic linking" | [3] |
| `fork` and `exec` with intimate data exchange | "can make them one single combined program" | [3] |
| Pipes, sockets, command-line arguments | Normally separate programs | [4] |
| Containers | "the analysis ... is unchanged" | [6] |

Two sentences in that answer carry the whole question. "Where's the line between two separate programs, and one program with two parts? This is a legal question, which ultimately judges will decide" [4]. And after conceding that sockets normally mean separate programs: "if the semantics of the communication are intimate enough, exchanging complex internal data structures, that too could be a basis to consider the two parts as combined into a larger program" [4].

Two corollaries matter for an adapter platform. A permissive shim does not launder a GPL library: if proprietary module A talks to GPL module C only through an X11-licensed module B, the FAQ calls that "legally irrelevant" because C is included in the whole [7]. And an interpreted program is data to its interpreter, so a GPL interpreter does not force a script's licence, unless the interpreter exposes bindings into GPL facilities, at which point the script is effectively linked to them [8]. The FAQ answers the mirror-image question there, but the reasoning cuts both ways.

### What courts have and have not decided

I found no judgment on whether a separate process keeps two programs apart. The closest attempt failed to reach the question:

- **Hellwig v. VMware.** The only sustained attempt to litigate whether proprietary kernel code combined with Linux is a derivative work. The Hamburg District Court dismissed it in July 2016 on German evidence rules; the Higher Regional Court affirmed on procedural grounds in February 2019, and Hellwig did not appeal. The Software Freedom Conservancy, which funded the case, states that the courts "did not address the main question of the case" [13][14]. The best-known attempt therefore decided nothing about the question.
- **Software Freedom Conservancy v. Vizio.** A third-party-beneficiary claim that GPLv2 requires Vizio to supply source and the ability to install modified software. The case is listed as ongoing, with trial in late 2026 [15]. It is about source and installation, not about linking.
- **Google v. Oracle** (US, 2021). The Court assumed the copied Java API declarations were copyrightable and held the copying was fair use, on facts that involved reimplementing an interface for a new platform [16]. It is a data point for interface reimplementation, not a rule that interfaces are free.
- **SAS Institute v. World Programming** (CJEU, 2012). In the EU, "neither the functionality of a computer program nor the programming language and the format of data files ... constitute a form of expression" and are not protected [17]. This helps anyone reimplementing a protocol, but it says nothing about GPL scope.

The practical conclusion is that a process boundary is a widely relied-on risk reduction with no judicial confirmation. That is not a reason to abandon it; it is a reason not to describe it as a safe harbour.

### WebAssembly

A wasm module is instantiated inside the host process. It calls host functions through imports and exposes functions to the host through exports, and the host passes data across that boundary [12]. On the FSF's dynamic-linking test that looks like a plugin in a shared address space, not an `exec` [3][5]. The opposite argument is that the engine interprets the module as data, which is the reasoning the FAQ uses for interpreted programs [8], and that a module importing only WASI sees a generic host interface rather than Totem's own. Neither argument has been tested.

The Linux Foundation's 2022 report, written by Armijn Hemel for a legal audience, declines to settle it. It says "whether something is a derivative of another program cannot be said without looking into the actual code itself, and no blanket statement can be given", and that the analysis needs "which methods are imported and exported, and how these are used" [12]. It also notes that wasm dynamic linking has no standard mechanism across compilers and depends on the toolchain [12]. The report carries its own disclaimer that it is not a legal document [12].

That suggests a distinction Totem can design around, though it is my reading, not the report's:

| Wasm shape | What the module sees | Closest FSF category | Risk |
| --- | --- | --- | --- |
| WASI-only component, bytes over a socket or pipe | A generic system interface | An ordinary program using system calls [27] | Lower |
| Component that imports Totem host functions and exchanges Totem structures | Totem's own API from inside Totem's process | A dynamically linked plug-in [3][5] | Higher |

The first shape is still in the host's address space, so the argument is not free. The second is very hard to distinguish from linking.

### Zigbee2MQTT converters and Home Assistant integrations

Licences and package versions below were checked on 2026-12-01.

| Artefact | Licence | How it loads | Consequence |
| --- | --- | --- | --- |
| Zigbee2MQTT | GPL-3.0 [18] | Whole Node process | A sidecar reached over MQTT keeps Totem's code outside it; its loader taken into Totem does not |
| zigbee-herdsman-converters | MIT [19] | JavaScript modules imported by Zigbee2MQTT | Reusable with the notice, including inside Totem's own runtime |
| Zigbee2MQTT external converters | Whatever their author granted [20] | JavaScript modules loaded by Zigbee2MQTT from a folder, working "identically to internal converters" [20] | They become part of the GPL program while Zigbee2MQTT runs them |
| Home Assistant core | Apache-2.0 [21] | Python process | Hostable with notices; Apache-2.0 is compatible with GPLv3, not GPLv2 [26] |
| ZHA integration | Apache-2.0 | In the HA process | Requires `zha` and `zha-quirks` [23] |
| zha package | Apache-2.0 | Python import | Version 2.5.1 requires zigpy 2.5.1 [24] |
| zigpy | GPL-3.0 [22] | Python import into the same process | The HA process becomes a combined work with GPL code |
| Zabbix | AGPL-3.0 [34] | Server process | Unmodified sidecar is outside §13; a patched one served to users is not |

"Hosting Zigbee2MQTT-derived converters" therefore has two very different meanings. Running Zigbee2MQTT as a sidecar and speaking MQTT to it keeps Totem's code outside a GPL program, and the converters inside it are the sidecar's business. Writing a converter runtime and loading Zigbee2MQTT's converter files or object shape into it is a different act, and the clean answer is not to. zigbee-herdsman-converters is MIT and can be used with its notice; Totem's own manifest should be its own schema, and the no-copy rule already rules out porting the loader.

Home Assistant is Apache-2.0 [21], so hosting it is permitted with notices. The licence problem is one level down. ZHA's manifest requires the `zha` package [23], and `zha` 2.5.1 requires `zigpy` 2.5.1 [24], which is GPL-3.0 [22]. A Python process that has imported ZHA has imported GPL code, and the FAQ's dynamic-linking answer points the same way [5]. Home Assistant installs integration requirements into the environment before loading the integration [25]; its official container does this at build time by installing requirements_all.txt [36][37], which pins zha==2.5.1, whose own dependency is zigpy==2.5.1 [24], so the standard image distributes the GPL dependency. That is a distribution choice, not an immunity: the running process is still a combined work, which is fine while it stays on the user's own machine [10], but whoever ships or serves that environment is the one with obligations.

Two further traps. Custom integrations carry whatever licence their author granted, and some grant nothing; a GPLv2-only integration cannot be combined with Apache-2.0 code at all [26]. And a permissive wrapper does not help: if Totem's MIT adapter is the only thing between the core and a GPL library, the FAQ's wrapper answer says the GPL part is still included in the whole [7].

### HomeKit

Apple's commercial position is stated plainly: a company that plans to "develop or manufacture a HomeKit accessory that will be distributed or sold" must be enrolled in the MFi Program, and MFi is where the HAP specification, the ADK, certification tools and "Works with Apple Home" badge artwork come from [28]. MFi certification runs from product plan through development and certification to mass production, and royalty terms are disclosed only under NDA [30][31]. Apple also publishes a Noncommercial Version of the HAP specification [29]; I could not open its terms without an Apple ID, so its exact restrictions are unverified here.

Apple's own open-source HomeKit ADK is the most useful fact in this section. It is Apache-2.0, archived, and last pushed in July 2022 [32]. Its README says it "can be used by any developer to prototype non-commercial smart home accessories" and that commercial accessories must use the commercial ADK available through MFi [32]. The repository's licence file, however, is the stock Apache-2.0 text with no non-commercial clause, and Apache-2.0 grants rights without that limit [32]. Which statement controls is a question for counsel, and it is a good illustration of how a README can carry a restriction the licence does not.

HAP-NodeJS, the library under Homebridge, is Apache-2.0 and says it is "not an Apple certified HAP implementation, as this is only available to members of the MFi program" [33]. Implementations of this kind have shipped for years and I found no public enforcement action against them, but that is an absence of evidence, not permission.

On copyright alone, a clean-room implementation is defensible. Copying the specification's prose would infringe; implementing the behaviour it describes is a different act. The CJEU has held that functionality and data formats are not protected expression [17], and the US Supreme Court treated interface reimplementation as fair use on the facts before it [16]. Neither case is about HAP, and neither creates a safe harbour. Three other risks survive a clean room:

- **Contract.** The non-commercial specification is licensed on Apple's terms, and MFi terms are under NDA [29][31]. A breach of those terms is actionable even where copyright is not.
- **Patents.** A clean room avoids copying, not patents. Whether Apple holds HAP patents and whether MFi licenses them is not public in the material I read (unverified).
- **Trademark.** "HomeKit" is Apple's mark and the badge artwork comes with MFi [28]. Describing compatibility is a different act from branding a product with it, and the line is a legal question.

There is also a provenance trap. HAP-NodeJS's Apache-2.0 licence covers the code its authors wrote; if they wrote it from Apple's non-commercial specification, that provenance travels with any port, and no licence Totem applies can cure it. I did not verify how HAP-NodeJS was written. The safe route is to build from observed protocol behaviour and public documentation, which is what principle 12 already demands.

On the evidence here, a clean-room HAP implementation is defensible for personal, non-commercial use built from the published specification and observed traffic. It is not a commercial distribution route without MFi or counsel, and Matter removes the question entirely.

## What it means for Totem

**Adapters.** A licence is a property of an adapter, and so is the runtime tier that follows from it. Neither belongs in the core. A copyleft adapter that runs as its own process is still an adapter with a path, inputs, outputs and children; the process boundary is invisible to routes, grants and things, which is what principle 1 asks for: the core sees the adapter interface, not the address space. What changes is who may load it where.

**Events.** The copyleft attaches to the program, not to the values it emits. The FSF FAQ says the output of a program is not, in general, covered by the copyright on its code [11], so an event produced by a GPL adapter is ordinary data and does not carry the licence into the recorder or a flow. This is the mechanism that lets a GPL adapter sit in a permissive system at all.

**Routes and grants.** Nothing new is needed. A route to a copyleft adapter is a normal route, and the grant model does not change: a licence is not a permission the bus checks, and adding a licence verb to grants would confuse a packaging rule with an authorisation rule. Licence and runtime tier belong in the manifest, and the supervisor enforces them.

**Stacking.** A copyleft parent that starts children in its own process makes them one program with it. Totem already wants parents to supervise children; across a licence boundary the supervision has to cross a process boundary too, and each child declares its own tier. Otherwise a GPL parent silently pulls its MIT children into a GPL distribution.

**A tension with principle 1.** If built-ins run in-process and third-party copyleft runs out of process, the "no privileged code path for built-ins" rule is broken by authorship. The fix is to make the rule licence-based rather than author-based: any strong-copyleft adapter runs out of process, including a built-in one, and any permissive adapter may run in-process, including a third-party one. Then the privilege follows from the licence, which is a fact about the code, not from who wrote it.

**Principle 12 is stronger than the licences.** The repository already forbids copying code from the projects it studies, whatever the licence (PRINCIPLES.md, principle 12). That rule makes most of the linking question moot for our own code: we are not porting Zigbee2MQTT, zigpy or HAP-NodeJS, so the only question left is how third-party adapters are packaged. It does not make the packaging question go away.

## Design implications

1. **Add `license` and `runtime_tier` to the adapter manifest, and make CI refuse `in_process` for a strong-copyleft licence.** The licensing topic already proposes the field; the check is what makes it real. The supervisor reads the manifest, not the registry description.
2. **Decide now that wasm counts as linking.** The wasm runtime admits only permissive licences, and a copyleft wasm adapter is refused at install with the reason recorded in an event. This is the conservative reading of an unsettled question, and it keeps one rule instead of two.
3. **If a copyleft adapter must be wasm, give it WASI and a socket only.** No Totem host imports, no shared Totem structures. That keeps it in the "ordinary program" category rather than the "dynamically linked plug-in" category, and it is a design constraint the runtime can enforce.
4. **Never embed a copyleft adapter in the Totem binary or its installer.** The FAQ says modules in the same executable file are definitely one program [4]. Separate file, separate version, separate download, separate source archive.
5. **Serve the source with the binary.** A registry that offers a GPL adapter's object code from a designated place is conveying it, and GPLv3 §6(d) then requires equivalent access to the Corresponding Source from the same place [1]. Record the exact upstream version in the install event.
6. **Keep the adapter protocol public, versioned and free of shared memory.** The defence against the "intimate semantics" argument is a protocol another host could implement, not a private ABI. Publish it with the SDK, and refuse adapters that reach for core internals.
7. **Run Zigbee2MQTT as a sidecar over MQTT; do not port its converter loader.** Use zigbee-herdsman-converters under MIT with its notice, or write converters from device documentation, against Totem's own manifest schema [19].
8. **Bridge Home Assistant over its WebSocket API first.** If Totem ever ships a hosted HA environment, ship its GPL dependency closure as a separate distribution with notices and source, and never bundle custom integrations whose licences are unknown [21][22][23].
9. **Do not ship a commercial HAP bridge.** Offer HAP, if at all, as an out-of-process, separately distributed, non-commercial artefact with counsel's sign-off, and point the product at Matter, which Apple supports and which needs CSA certification rather than MFi [28].
10. **Get counsel before three specific things:** loading any copyleft code in-process, distributing any HAP implementation, and operating a service that installs GPL packages on users' behalf.

## Open questions

1. **Is an in-process wasm component linking?** Options: treat it as linking (recommended), treat WASI-only components as separate programs, or ask counsel to draw the line. Recommendation: treat all wasm as linking until counsel says otherwise; the WASI-only exception is worth asking about because it is the one shape with a principled argument.
2. **Does Totem distribute copyleft adapters, or only run ones the user installs?** Bundling makes Totem the conveyer and puts the source obligation on us; user installation leaves it with the user; a registry sits in between and conveys from a designated place [1]. Recommendation: user-installed in Phase 0, a registry with a source service later.
3. **Core licence.** Apache-2.0 is compatible with GPLv3 [26], so an in-process GPL adapter is technically possible if the combined distribution is GPLv3. That would put the core under GPLv3 in every bundle that contains one. Recommendation: Apache-2.0 core, copyleft always out of process, so the core never has to change licence for an adapter.
4. **HomeKit: personal-use bridge, MFi, or Matter only?** A personal-use bridge is the lowest-cost experiment and the highest legal uncertainty; MFi is a commercial commitment with NDA terms; Matter is the route Apple documents beside HomeKit, with an open SDK and CSA certification [28][35]. Recommendation: Matter for the product, HAP out of process behind an explicit non-commercial flag, counsel before either ships.
5. **In a hosted Totem, who installs packages?** If the service pip-installs into a per-user environment, Totem is closer to conveying than if the user's own box does it [25]. Recommendation: the user's box installs; the service never fetches GPL packages on a user's behalf.
6. **Which law governs?** The EU and US readings of interface reimplementation differ [16][17], and the GPL question is copyright law in each jurisdiction. Counsel should say which applies to Totem's distribution and hosting before either is designed around.

## Sources

1. https://www.gnu.org/licenses/gpl-3.0.txt
2. https://www.gnu.org/licenses/agpl-3.0.txt
3. https://www.gnu.org/licenses/gpl-faq.html#GPLPlugins
4. https://www.gnu.org/licenses/gpl-faq.html#MereAggregation
5. https://www.gnu.org/licenses/gpl-faq.html#GPLStaticVsDynamic
6. https://www.gnu.org/licenses/gpl-faq.html#AggregateContainers
7. https://www.gnu.org/licenses/gpl-faq.html#GPLWrapper
8. https://www.gnu.org/licenses/gpl-faq.html#IfInterpreterIsGPL
9. https://www.gnu.org/licenses/gpl-faq.html#AGPLv3InteractingRemotely
10. https://www.gnu.org/licenses/gpl-faq.html#NoDistributionRequirements
11. https://www.gnu.org/licenses/gpl-faq.html#GPLOutput
12. https://www.linuxfoundation.org/hubfs/LF%20Research/Web%20Assembly%20for%20Legal%20Professionals%20-%20Report.pdf
13. https://sfconservancy.org/copyleft-compliance/vmware-lawsuit-faq.html
14. https://sfconservancy.org/news/2019/apr/02/vmware-no-appeal/
15. https://sfconservancy.org/copyleft-compliance/vizio.html
16. https://www.supremecourt.gov/opinions/20pdf/18-956_d18f.pdf
17. https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:62010CJ0406
18. https://github.com/Koenkk/zigbee2mqtt
19. https://github.com/Koenkk/zigbee-herdsman-converters
20. https://www.zigbee2mqtt.io/advanced/more/external_converters.html
21. https://github.com/home-assistant/core
22. https://github.com/zigpy/zigpy
23. https://raw.githubusercontent.com/home-assistant/core/dev/homeassistant/components/zha/manifest.json
24. https://pypi.org/pypi/zha/json
25. https://developers.home-assistant.io/docs/creating_integration_manifest
26. https://www.apache.org/foundation/license-faq.html
27. https://raw.githubusercontent.com/torvalds/linux/master/LICENSES/exceptions/Linux-syscall-note
28. https://developer.apple.com/apple-home/
29. https://developer.apple.com/accessories/
30. https://mfi.apple.com/en/how-it-works.html
31. https://mfi.apple.com/en/faqs.html
32. https://github.com/apple/HomeKitADK
33. https://github.com/homebridge/HAP-NodeJS
34. https://github.com/zabbix/zabbix
35. https://github.com/project-chip/connectedhomeip
36. https://raw.githubusercontent.com/home-assistant/core/dev/Dockerfile
37. https://raw.githubusercontent.com/home-assistant/core/dev/requirements_all.txt
