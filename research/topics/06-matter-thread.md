# Matter and Thread: data model, commissioning, bridges and Rust support

## Summary

- Matter models a device as a **node** of numbered **endpoints**, each holding **clusters** of **attributes**, **commands** and **events**; **device types** are centrally assigned and versioned [7][14][15].
- It is an IPv6 device-control protocol with **fabrics**, per-fabric node identities, certificates and ACLs, PASE/attestation/CASE commissioning, and multi-admin via separate fabrics, Fabric Sync or 1.6 Joint Fabric [9][10][22].
- **Thread** supplies the IPv6 mesh; a **Thread Border Router** provides routing, SRP/mDNS discovery, DHCPv6 prefix delegation and NAT64; OpenThread's OTBR is the open-source implementation [11][12][33][36].
- **Rust is real but young**: `rs-matter` 0.5.1 (29 November 2026) is a `no_std` Matter 1.6 stack for accessories and controllers, with an unstable API and certification ahead; the Rust Thread work I found is OpenThread bindings (`openthread` 0.5.0) [27][28][29][31][32].
- **Verdict**: Matter is a strong adapter family and an optional interoperability profile, but a poor core Thing model: it is centrally governed, attribute-first and fabric-scoped, while Totem needs an open, event-first, adapter-defined graph [7][14][16][22].

## How it works

### Node, endpoint, cluster, attribute, command, event

Matter's data model is a tree [7][14]. A **node** is the addressable unit on a fabric; one physical device appears as one node per fabric it belongs to [7][14]. **Endpoints** are numbered from 0. Endpoint 0 holds utility clusters for discovery, addressing, diagnostics and update; application endpoints hold the rest [14][15]. A **cluster** is the lowest independent functional element and groups **attributes** (state, configuration, capability), **commands** (actions) and **events** (recorded transitions with timestamp, priority and event number) [14].

| Level | What it is | Example |
| --- | --- | --- |
| Node | Addressable unit of a fabric | A dimmable bulb |
| Endpoint | Numbered feature set inside a node | The light; an occupancy sensor |
| Cluster | Typed interface of attributes, commands and events | On/Off (0x0006), Level Control (0x0008) |
| Attribute | State, configuration or capability | `OnOff`, `CurrentLevel` |
| Command | Action with a request and optional response | `On`, `Off`, `Toggle` |
| Event | Recorded transition with priority and number | `StartUp`, `ReachableChanged` |

On/Off (0x0006) has a mandatory `OnOff` boolean, optional timing attributes, `Off`/`On`/`Toggle` commands, and no events at all [16]. Bridged Device Basic Information (0x0039) has a mandatory `Reachable` boolean and events such as `StartUp` and `ReachableChanged` [18]. Events are a per-cluster choice, not a universal stream. Clusters carry a revision, and clusters with features carry a feature map; device types have their own revision [14][16].

### Paths and the interaction model

Paths run node, endpoint, cluster, then attribute, event or command, with wildcards at endpoint and cluster level; group paths replace the node with a 16-bit group ID [8]. The interaction model has read, write, invoke and subscribe; writes and invokes can be timed to close a replay window [8]. Subscriptions are how controllers receive change reports instead of polling [8].

### Device types

A **device type** is a named cluster set for an endpoint, with an ID, a revision and conformance rules; a node cannot claim one without its required feature sets [14]. The Device Library is one of the four specification documents [6]. Examples include Root Node (0x0016), Aggregator (0x000E), Bridged Node (0x0013), On/Off Light (0x0100) and Thread Border Router (0x0091) [15]. Matter 1.5 added cameras, closures, soil sensors and an energy tariff device type [2]. The CSA downloads page also lists 1.6.1 [5].

Manufacturer Specific Extensions (Section 7.19) are the escape hatch: vendor clusters use a Manufacturer Extension Identifier [13]. They remain vendor-scoped and code-generated, not a schema an adapter can define at runtime [13].

### Fabrics, identity and permissions

A **fabric** is a set of nodes sharing a root certificate authority and a 64-bit Fabric ID; each node has a Node Operational Certificate and a 64-bit node ID within it [10]. A device on two fabrics is represented by two nodes, and their node IDs may differ [14]. The data model is shared across fabrics, but **fabric-scoped attributes** are visible only within their fabric [10][14]. `SupportedFabrics` has a minimum of 5, so a conformant node must support at least five fabrics [22].

Operational Credentials exposes the fabric table, NOCs, trusted roots, `CurrentFabricIndex` and `RemoveFabric` [22].

Access Control holds a fabric-scoped ACL array of privilege, authentication mode, subjects and targets; reading or writing it requires administer privilege, and changes emit `AccessControlEntryChanged` events [19]. Multi-admin has two shapes. In **separate fabrics**, each ecosystem commissions the device into its own fabric; Matter 1.4's Enhanced Multi-Admin is an optional single-consent experience, and Fabric Sync commissions each other's Fabric Bridge nodes into private fabrics [3][25]. In **one shared fabric**, Matter 1.6's Joint Fabric lets controllers co-administer one fabric through a central Datastore, counts as one fabric toward capacity, and uses Joint Fabric Administrator and JF Datastore clusters [1][23][26].

### Commissioning

Commissioning assigns fabric credentials to a new device [9]:

1. **Discover.** BLE advertising, a Wi-Fi Soft AP or DNS-SD; the 12-bit discriminator is mandatory and advertising usually lasts 3 to 15 minutes [12]. Thread devices register with an SRP service on a border router, which proxies their records to mDNS [12].
2. **PASE.** The passcode from the onboarding payload establishes the session, and the commissioner arms a fail-safe for rollback [9].
3. **Read and configure.** Descriptor on endpoint 0 lists endpoints and device types; Basic Information supplies vendor, product and serial number; `SetRegulatoryConfig` sets location and country [9].
4. **Attest.** The commissioner reads the Device Attestation Certificate and Product Attestation Intermediate, then verifies a signed challenge [9].
5. **Issue credentials.** The device returns a CSR; the commissioner installs the trusted root and a NOC [9].
6. **Provision the network and finish.** For Wi-Fi or Thread the commissioner calls `AddOrUpdateWi-FiNetwork` or `AddOrUpdateThreadNetwork`, then `ConnectNetwork`; Ethernet skips this. Operational DNS-SD, CASE and `CommissioningComplete` disarm the fail-safe [9][21].

Matter 1.4.1 added an NFC payload but still used BLE; 1.6 allows full commissioning over NFC [1], and 1.4.2 added Wi-Fi-only commissioning [4]. A second fabric is added by opening a commissioning window with `OpenCommissioningWindow` or `OpenBasicCommissioningWindow` (`RevokeCommissioning` closes it) and commissioning again [20][9].

### Bridges

A bridge is a Matter node that exposes non-Matter devices as endpoints. The bridge endpoint carries the Aggregator device type (0x000E); each bridged device is an endpoint with Bridged Node (0x0013) and Bridged Device Basic Information (0x0039), and the bridge's Descriptor `PartsList` names the children [15][17][18]. BDBI marks the endpoint as bridged and carries its identity and reachability [18].

The SDK's Linux bridge example adds and removes endpoints at runtime and needs a statically declared superset of clusters because code generation assumes a fixed layout [24]. The bridge is the single Matter node; children are endpoints, not separate nodes. Fabric Sync builds on this by synchronizing a Fabric Bridge's children into another ecosystem's fabric [25].

### Matter over Thread, and Thread itself

Matter runs over IPv6, Thread is an IPv6 mesh, and a Thread Border Router is the stub router between the Thread partition and Wi-Fi or Ethernet [11]. Thread nodes register with SRP and the border router proxies mDNS, so controllers resolve DNS-SD names, not link-local addresses [11][12]. Thread credentials are provisioned through Network Commissioning, which has Wi-Fi, Thread and Ethernet features and `AddOrUpdateThreadNetwork` / `ConnectNetwork` commands [21]. Thread 1.4 credential sharing lets a 1.4 border router hand credentials over with a one-time passcode and an ephemeral PSKc over DTLS [33]. Matter 1.4 introduced certifiable Home Routers and Access Points, combining a Wi-Fi access point, a Thread border router and a secure directory for Thread credentials [3].

Thread 1.4 adds DHCPv6 prefix delegation, NAT64/DNS64, Thread-over-Infrastructure (TREL) tunnelling of 802.15.4 frames over UDP/IPv6, enhanced diagnostics and optional TCAT commissioning [33][34]. The Thread Group's specification page offers Thread 1.4.1 [35]; OpenThread claims implementation of Thread 1.4.0 [39].

Thread is IPv6 over IEEE 802.15.4, with a 250 kbps PHY, about 125 kbps at best and a 1280-byte IPv6 MTU [11]. A network has one Leader, up to 32 Mesh Extenders and up to 511 children per parent [38]. A border router provides IP routing, mDNS/SRP discovery, DHCPv6 prefix delegation, NAT64, external commissioning and a Border Agent [36]. OTBR uses a Radio Co-Processor design, adds an mDNS publisher, a PSKc generator and a firewall, is BSD-3 licensed, and runs on Linux and macOS [36][37].

### Rust implementations

| Project | What it is | Status (1 December 2026) | Licence |
| --- | --- | --- | --- |
| `rs-matter` | Pure-Rust, `no_std` Matter stack | 0.5.1, 2026-11-29; Matter 1.6 claimed; accessory and controller; unstable API; certification ahead [27][28][29] | Apache-2.0 [27] |
| `rs-matter-server` | Third-party controller server with the matterjs-server WebSocket API | README claims Home Assistant use; Bluetooth compiled only; OTA missing [30] | Apache-2.0 [30] |
| `openthread` (esp-rs) | Async Rust bindings to OpenThread | 0.5.0, 27 November 2026; ESP32 and nRF radio drivers; host RCP example [31][32] | Apache-2.0 or MIT [31] |
| `matter.js` | TypeScript devices, bridges and controllers | Not CSA-certified as a library [40]; Home Assistant's Python server moved to `matterjs-server` [41] | Apache-2.0 [40] |

`rs-matter` is the only Rust Matter implementation in the CSA's `project-chip` organisation that I found [27]. It scales from a 1 MB flash, 256 KB RAM MCU, with about 60 KB of `.bss` and 20 KB of stack at its smallest [27]. It claims testing with Google Home, Apple Home, Alexa, Home Assistant, SmartThings and IKEA Dirigera [27]. It supports controllers and commissioners as well as accessories, so a Totem controller need not be Python or Node [27].

Home Assistant's Matter support is built on a Matter Server that speaks WebSocket; the Python server's final release was 8.1.2 and it moved to `matterjs-server`. `matter.js` is not CSA-certified as a library [41][40]. `rs-matter-server` is a Home-Assistant-compatible controller whose README claims 11.4 MiB resident against 199.6 MiB, but lists missing OTA and an untested Bluetooth path [30]. The Rust Thread work I found is the `openthread` crate, which wraps the OpenThread library rather than reimplementing Thread [31][32].

## What it means for Totem

Matter's hierarchy maps almost one-to-one onto Totem's vocabulary, which is why it is tempting as the core. A node is a thing, an endpoint is a part, a cluster is a capability, an attribute is a parameter, a command is an action, an event is an event. That is good enough for an adapter and too lossy for a core.

| Matter | Totem | The mismatch |
| --- | --- | --- |
| Node | Thing | Matter identity is per fabric and can change on re-commissioning; Totem identity must survive it [14][22] |
| Endpoint | Thing, usually a child or part | Matter endpoints are numbered per node; Totem needs arbitrary depth and adapter-local identifiers [14][17] |
| Cluster | Capability or parameter group | Matter cluster IDs and revisions are centrally assigned; Totem capabilities must be adapter-defined [13][14] |
| Attribute | Parameter | Matter is attribute-first; Totem wants changes as events [16][18] |
| Command | Action | Matter commands have fixed schemas; Totem actions need adapter-defined schemas [8] |
| Event | Event | Matter events exist only where a cluster defines them; Totem's stream is universal [16][18] |
| Device type | Profile or label | Matter device types are a centrally defined library; a Totem thing is an instance of an adapter schema [14][15] |
| Fabric | Trust domain | Matter fabrics require certificates and NOCs; Totem permissions should not require PKI for a bank feed [10][22] |
| Bridge | Stacked adapter | Matter composition is endpoint ownership inside one node; Totem composition is adapter ownership [18][24] |

The useful parts are structural: Descriptor publishes device types, server and client clusters and child parts without a registry [17]; conformance and feature maps version a capability without forking it [14]; fabric and ACL scope permissions and audit changes [19]. Copy the patterns, not the identifiers.

**Adapters.** Matter should arrive as an adapter family: `matter-controller` owns fabric credentials and subscriptions; `matter-bridge` exposes Totem things as Matter endpoints; `thread-network` owns Thread credentials and diagnostics; `otbr` owns a border router. The core sees only things and events. This fits principle 8: the adapter holds the secure connection, and without it no Matter state is stored.

**Things.** A Matter node becomes one thing, each endpoint a child thing with a `part_of` relation. That fits "adapters stack", but Matter's stack is one bridge node owning child endpoints [18][24], while Totem's can be deeper and owned by an adapter rather than another thing. The adapter presents the tree; the core must not assume a tree. Identity needs care: Basic Information's serial number and unique ID are optional [9][42], and the node ID is per fabric and can change on re-commissioning [14][22]. Use an adapter-assigned Totem ID plus external keys (fabric ID, node ID, endpoint number) and a documented reconciliation rule. Using the Matter node ID as the Totem ID would make a factory reset look like a new thing.

**Events.** The adapter should emit at least three kinds: `state.changed` when an attribute report changes a value, with endpoint path, cluster ID, attribute ID, old and new value; `domain.event` when a cluster event arrives, with cluster ID, event ID, priority, timestamp and event number [14][18]; and `action.invoked` / `action.completed` around a command and its response [8]. That keeps Matter's metadata without making attributes the core's primary record. A light turning on through On/Off is a `state.changed` event, not a Matter event, because On/Off defines none [16]. Totem can accept that or have the adapter synthesise `light.on`; that is a product decision.

**Flows.** Matter defines no automation engine [8]. Clusters, bindings and groups describe what a device can do and how to address it, not when or why [8][15]. Every flow is therefore Totem's own, with Matter as input and output. A flow can subscribe to `ReachableChanged` or `state.changed` for `OnOff` and invoke `On` or `Toggle` elsewhere. Groupcast lets a flow address many endpoints at once, with the fabric ID in the multicast address [8][11].

**Permissions.** Matter's fabric and ACL shape is worth borrowing: a trust domain, grants scoped to it, subjects and targets, and an audit event on every change [19]. NOCs, attestation and vendor IDs are the price of Matter interoperability, not of letting a flow read a bank feed [10][13][22].

| Totem principle | Fit as Totem's core | Reason |
| --- | --- | --- |
| 1. Everything is an adapter | Poor | Matter has no adapter concept; its extension unit is firmware and a spec revision [13] |
| 2. Adapters stack | Partial | Aggregator and Bridged Node model a node owning child endpoints, not a general adapter stack [15][24] |
| 3. Core is an event stream | Poor | State is attribute-first and events are optional per cluster [16][18] |
| 4. Any adapter input, output, or both | Partial | Client/server clusters and bindings exist, but roles are defined per cluster [14] |
| 5. Push or pull must not matter | Partial | Subscriptions exist, but sleepy devices and report intervals leak into behaviour [8][11] |
| 6. Generalise to things | Poor | Device types and cluster IDs are assigned centrally [13][15] |
| 7. Aggregate, control, anything | Not applicable | Matter defines no automation engine and no general data aggregation [8] |
| 8. Server knows nothing by default | Partial | A controller holds fabric credentials, but that state can live in the adapter [10][22] |
| 9. No UI in the core | Not applicable | Matter says nothing about UI |
| 10. It drives things for you | Not applicable | Matter has ACLs, not an agent or a permission UI [19] |
| 11. Rust core, schema-first | Good | IDL and XML codegen, typed clusters and revisions are a strong precedent [13][14][27] |

Matter is a device interoperability protocol; Totem is an integration platform. Matter is the common vocabulary for home devices and the wrong vocabulary for everything else.

## Design implications

1. **Ship Matter as an adapter family, not a core schema.** Separate `matter-controller`, `matter-bridge`, `thread-network` and `otbr` adapters. Keep Matter types inside those crates so the core exposes only things, capabilities and events. This satisfies principle 6 without pretending a car is a cluster.

2. **Map node and endpoint to a thing tree with stable Totem IDs.** Use adapter ID plus fabric ID, node ID and endpoint as the external key. Prefer Basic Information serial number or unique ID when present, but they are optional, so keep a fallback and a re-commissioning rule [9][14][42].

3. **Namespace capabilities instead of adopting cluster IDs as core types.** Represent a cluster as `matter:<cluster-id>/<revision>` with its feature map, and let other adapters define their own namespaces. Do not put `OnOff` in the core [14][16].

4. **Emit `state.changed`, `domain.event` and `action.*` as distinct event kinds.** Carry endpoint path, cluster ID, attribute or event ID, priority, timestamp and event number. That keeps Matter's metadata without making the core attribute-first [8][14][18].

5. **Treat a bridge as a stacked adapter with lifecycle.** Create one child thing per bridged endpoint, handle add, remove and reachability, and re-read `PartsList` when it changes [17][18][24].

6. **Borrow fabric and ACL shape for permissions, not the PKI.** Model a trust domain, grants with subject, target and privilege, and an audit event on every change. Do not require NOCs or attestation for non-Matter adapters [19][22].

7. **Make commissioning an explicit flow with states and a fail-safe.** Expose discovery, PASE, attestation, network provisioning, CASE and completion as events. Keep fabric credentials and the commissioning window inside the Matter adapter; the core should never hold a private key [9][20][22].

8. **Keep Thread separate from Matter.** The `thread-network` adapter owns credentials, border-router selection and diagnostics; Matter device adapters attach to a network. A border router is a thing with health and topology events, not a core assumption [11][36][37].

9. **Subscribe first and poll only as a fallback.** Use Matter subscriptions, expose subscription health and last-report time, and honour sleepy-device timing. Flows can see one interface; the platform should not promise one latency [8][11].

10. **Use Matter's schema and code generation as the pattern for the adapter SDK.** One schema per adapter, generating Rust types, the API, MCP tools and the CLI. Matter's IDL and XML pipeline shows this scales to the full cluster library [13][14][27].

## Open questions

1. **What is a thing's identity across re-commissioning?** Options: a global Totem ID plus external Matter keys (recommended), the Matter node ID as identity (simple, but a factory reset creates a new thing), or per-adapter identity (isolates adapters but fragments the graph). Recommendation: global ID plus external keys, with an explicit merge rule.

2. **Controller first, or bridge first?** A controller ingests Matter devices; a bridge exposes Totem to Apple, Google and Alexa but needs certification. Recommendation: controller first, bridge once there is a certified vendor and product identity.

3. **Should Matter cluster IDs become Totem's canonical home vocabulary?** Options: an optional `matter` profile (recommended), canonical use for home devices (simpler ecosystem mapping, but imports a central registry into the core), or no mapping (clean core, no ecosystem hints). Recommendation: the optional profile.

4. **What is the Thread border router strategy?** Options: an `otbr` adapter around the existing BSD-3 OTBR (recommended), a Totem One hub with an 802.15.4 radio and RCP, or third-party border routers. Recommendation: OTBR adapter first; hardware only if the hub needs to own the radio.

5. **How should attribute reports appear in an event-first core?** Options: emit every report (simple, noisy), emit only on value change (quiet, loses liveness), or `state.changed` on change plus a periodic `state.reported` heartbeat (recommended). Decide before storage retention: a chatty energy cluster would dominate the log.

6. **Which multi-admin posture does Totem take?** Options: own fabric plus commissioning windows (simplest), Fabric Sync (share across private fabrics), or Joint Fabric (co-administer one fabric, requires an anchor CA and the Joint Fabric Administrator role). Recommendation: own fabric plus commissioning windows first; Joint Fabric only for professional property management.

Principle 3 says everything emits events, but Matter carries most state as attributes [16][18]; the adapter can synthesise `state.changed`, but that is a translation. Principle 5 says push or pull must not matter, but sleepy Thread devices and mains-powered Wi-Fi devices do not report at the same cadence [8][11]; flows can see one interface, but not one latency. Principle 6 says generalise to things, while Matter's type system is a fixed library [14][15]; it can live inside an adapter, but not define the core.

## Sources

1. CSA, "Matter 1.6 announcement", 17 June 2026. https://csa-iot.org/newsroom/matter-1-6-enables-more-intuitive-setup-multi-ecosystem-experiences-and-context-driven-control/
2. CSA, "Matter 1.5 announcement", 20 November 2025. https://csa-iot.org/newsroom/matter-1-5-introduces-cameras-closures-and-enhanced-energy-management-capabilities/
3. CSA, "Matter 1.4 Enables More Capable Smart Homes", 7 November 2024. https://csa-iot.org/newsroom/matter-1-4-enables-more-capable-smart-homes/
4. CSA, "Matter 1.4.2: Enhancing Security and Scalability for Smart Homes", 11 August 2025. https://csa-iot.org/newsroom/matter-1-4-2-enhancing-security-and-scalability-for-smart-homes/
5. CSA, "Alliance Specification Downloads" (lists Matter 1.6.1 and earlier), read 2026-12-01. https://csa-iot.org/developer-resource/specifications-download-request/
6. Matter Handbook, "Specification", read 2026-12-01. https://handbook.buildwithmatter.com/specification/
7. Google Home Developers, "The Device Data Model". https://developers.home.google.com/matter/primer/device-data-model
8. Google Home Developers, "Interaction Model Concepts". https://developers.home.google.com/matter/primer/interaction-model
9. Google Home Developers, "Commissioning". https://developers.home.google.com/matter/primer/commissioning
10. Google Home Developers, "The Fabric". https://developers.home.google.com/matter/primer/fabric
11. Google Home Developers, "Thread and IPv6". https://developers.home.google.com/matter/primer/thread-and-ipv6
12. Google Home Developers, "Commissionable and Operational Discovery". https://developers.home.google.com/matter/primer/commissionable-and-operational-discovery
13. Google Home Developers, "Create a sample cluster" (MS Extensions, Section 7.19). https://developers.home.google.com/matter/extensions/sample-cluster
14. Silicon Labs, "The Matter Data Model" (v2.9.2). https://docs.silabs.com/matter/latest/matter-fundamentals-data-model/
15. Project CHIP, `matter-devices.xml`, `master` branch, read 2026-12-01. https://github.com/project-chip/connectedhomeip/blob/master/src/app/zap-templates/zcl/data-model/chip/matter-devices.xml
16. Project CHIP, `onoff-cluster.xml`, `master` branch, read 2026-12-01. https://github.com/project-chip/connectedhomeip/blob/master/src/app/zap-templates/zcl/data-model/chip/onoff-cluster.xml
17. Project CHIP, `descriptor-cluster.xml`, `master` branch, read 2026-12-01. https://github.com/project-chip/connectedhomeip/blob/master/src/app/zap-templates/zcl/data-model/chip/descriptor-cluster.xml
18. Project CHIP, `bridged-device-basic-information-cluster.xml`, `master` branch, read 2026-12-01. https://github.com/project-chip/connectedhomeip/blob/master/src/app/zap-templates/zcl/data-model/chip/bridged-device-basic-information-cluster.xml
19. Project CHIP, `access-control-cluster.xml`, `master` branch, read 2026-12-01. https://github.com/project-chip/connectedhomeip/blob/master/src/app/zap-templates/zcl/data-model/chip/access-control-cluster.xml
20. Project CHIP, `administrator-commissioning-cluster.xml`, `master` branch, read 2026-12-01. https://github.com/project-chip/connectedhomeip/blob/master/src/app/zap-templates/zcl/data-model/chip/administrator-commissioning-cluster.xml
21. Project CHIP, `network-commissioning-cluster.xml`, `master` branch, read 2026-12-01. https://github.com/project-chip/connectedhomeip/blob/master/src/app/zap-templates/zcl/data-model/chip/network-commissioning-cluster.xml
22. Project CHIP, `operational-credentials-cluster.xml`, `master` branch, read 2026-12-01. https://github.com/project-chip/connectedhomeip/blob/master/src/app/zap-templates/zcl/data-model/chip/operational-credentials-cluster.xml
23. Project CHIP, `joint-fabric-administrator-cluster.xml`, `master` branch, read 2026-12-01. https://github.com/project-chip/connectedhomeip/blob/master/src/app/zap-templates/zcl/data-model/chip/joint-fabric-administrator-cluster.xml
24. Project CHIP, "Matter Linux Bridge Example" README, `master` branch, read 2026-12-01. https://github.com/project-chip/connectedhomeip/blob/master/examples/bridge-app/linux/README.md
25. Project CHIP, "Fabric Synchronization Guide". https://project-chip.github.io/connectedhomeip-doc/guides/fabric_synchronization_guide.html
26. Project CHIP, "Joint Fabric Guide". https://project-chip.github.io/connectedhomeip-doc/guides/joint_fabric_guide.html
27. Project CHIP, `rs-matter` README, read 2026-12-01. https://github.com/project-chip/rs-matter
28. Project CHIP, `rs-matter` CHANGELOG (0.5.1, 29 November 2026). https://github.com/project-chip/rs-matter/blob/main/CHANGELOG.md
29. crates.io, `rs-matter` (0.5.1, 29 November 2026). https://crates.io/crates/rs-matter
30. `rs-matter-server` README, read 2026-12-01. https://github.com/mrfyda/rs-matter-server
31. esp-rs, `openthread` README, read 2026-12-01. https://github.com/esp-rs/openthread
32. crates.io, `openthread` (0.5.0, 27 November 2026). https://crates.io/crates/openthread
33. Thread Group, "Thread 1.4 Features White Paper", September 2024. https://threadgroup.org/Portals/0/Documents/Thread_1.4_Features_White_Paper_September_2024.pdf
34. Thread Group, "Thread 1.4 release announcement", 4 September 2024. https://threadgroup.org/newsroom/blog/thread-14-paves-the-path-for-smart-devices-to-work-together-regardless-of-their-ecosystem-or-manufacturer
35. Thread Group, "Thread 1.4.1 Specification" request page, read 2026-12-01. https://threadgroup.org/ThreadSpec
36. OpenThread, "OpenThread Border Router". https://openthread.io/guides/border-router
37. OpenThread, `ot-br-posix` README, read 2026-12-01. https://github.com/openthread/ot-br-posix
38. OpenThread, "Node Roles and Types". https://openthread.io/guides/thread-primer/node-roles-and-types
39. OpenThread, `openthread` README, read 2026-12-01. https://github.com/openthread/openthread
40. matter.js, README, read 2026-12-01. https://github.com/matter-js/matter.js
41. Open Home Foundation, "Matter Server" README (python-matter-server 8.1.2 final). https://github.com/home-assistant-libs/python-matter-server
42. Project CHIP, `basic-information-cluster.xml`, `master` branch, read 2026-12-01. https://github.com/project-chip/connectedhomeip/blob/master/src/app/zap-templates/zcl/data-model/chip/basic-information-cluster.xml
