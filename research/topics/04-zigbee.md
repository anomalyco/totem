# Zigbee in practice: ZCL, coordinator stacks, and the shape of a Totem adapter

## Summary

- Zigbee's application model is already generic: a device exposes endpoints, each endpoint a
  set of clusters, each cluster a set of attributes and commands. A Totem thing can be built
  from that without a table of device types [1].
- A coordinator is split in two: vendor firmware on a radio MCU and a host stack speaking
  EZSP, ZNP, ZBOSS or Spinel. Most logic runs on the host, but the seam shows through in
  firmware compatibility, NCP policies and per-adapter feature gaps [21][22][23][24][25].
- ZHA and Zigbee2MQTT differ in runtime and plumbing, not in shape: interview the device, keep
  a per-device translation layer (quirks or converters), then publish capabilities [6][9][10][11].
- Reporting is configured, not free: a coordinator sees the attributes it asked the device to
  report, plus what it reads. A bulb changed by a bound remote may never reach it [1][19].
- Rust has a real host-side Zigbee stack in Ziggurat (Apache-2.0) and several young NCP-host
  crates, but nothing in Rust is as mature as zigpy or zigbee-herdsman [25][27].

## How it works

### ZCL: the application model

The Zigbee Cluster Library (ZCL) is a library of clusters, not a taxonomy of devices. A cluster
is "a related collection of commands and attributes" defining one interface. The entity that
stores the attributes is the cluster's *server*; the entity that manipulates them is its
*client*; attributes may also sit on the client where a cluster needs it. Type 1 clusters are
driven client to server (On/Off is the spec's example), type 2 clusters server to client
(Temperature Measurement reporting) [1].

A cluster identifier maps to exactly one cluster specification, and a derived cluster may add
requirements to a base cluster while sharing its identifier space. Every implemented cluster
also carries the global `ClusterRevision` attribute, so a client can tell which revision of the
spec the device implements [1].

Most of the work is done by the same general commands in every cluster: Read Attributes
(`0x00`), Write Attributes (`0x02`), Configure Reporting (`0x06`), Read Reporting Configuration
(`0x08`), Report Attributes (`0x0a`), Default Response (`0x0b`) and Discover Attributes
(`0x0c`) [1]. Reporting is a subscription with a minimum interval, a maximum interval and a
reportable change, defined as "the minimum change to the attribute that will result in a
report" [1]. A device whose reporting was never configured will sit silent indefinitely.

A ZCL frame is small: frame control (frame type, manufacturer-specific bit, direction, disable
default response), an optional 16-bit manufacturer code, an 8-bit transaction sequence number,
an 8-bit command identifier, then the payload [1]. Manufacturers may add clusters, commands or
attributes; the frame carries the manufacturer code, and a device that does not recognise the
code does not carry out the command. Cluster IDs `0x0000`–`0x7fff` are standard and
`0xfc00`–`0xffff` manufacturer-specific [1].

A device exposes one or more *endpoints*, and each endpoint has a simple descriptor whose input
cluster list is the server clusters it supports and whose output cluster list is the client
clusters it supports [1]. This is why a two-gang switch is one radio with two On/Off servers on
two endpoints, not two devices.

| ID | Cluster | Typical role |
| --- | --- | --- |
| `0x0000` | Basic | identity: manufacturer, model, ZCL version, power source |
| `0x0006` | On/Off | relay or bulb state |
| `0x0008` | Level | dimming |
| `0x0300` | Color Control | colour and colour temperature |
| `0x0402` | Temperature Measurement | sensors |
| `0x0702` | Metering | energy meters |
| `0x0019` | OTA Upgrade | firmware transfer |

The specification read here is 07-5123 revision 8 (December 2019) [1].

### Under the clusters: the mesh

A Zigbee network has at most one coordinator, multiple routers and multiple end devices. The coordinator forms the network, uses network address `0x0000`, and normally also
acts as trust centre (it manages security settings and authorisations) and network manager.
Routers relay traffic; sleepy end devices power their radio down and must poll their parent,
because nothing is sent to them until they ask [2].

Addressing is stochastic: each device that joins is given a randomly assigned 16-bit network
address by the device it joins, performs conflict detection on it, and keeps it even if its
parent changes [3]. The 64-bit IEEE address is the stable identity; ZHA calls it the device's
unique MAC address when discussing radio migration [8]. Network identity is the extended PAN
ID, a 64-bit value set by the coordinator when the network is formed and not changed while it
operates [3].

Delivery is best effort: a unicast with no route triggers route discovery, a failed
acknowledged unicast can trigger route repair, and retries happen at MAC, network and APS
layers, with an optional end-to-end acknowledgement [4]. Treating "no error" as "delivered" is
guessing.

Joining is controlled. A permit-join request is normally broadcast to all routers, which opens
the network for a number of seconds [3]; Zigbee2MQTT exposes this as "joining enabled" and new
devices cannot join while it is closed [12]. Zigbee 3.0 devices that can join must support
installation codes: a random value fitted at manufacture, used to encrypt the initial transport
of the network key from the trust centre to the joining device [5]. That code has to reach the
coordinator out of band, by typing or scanning it.

Devices can also talk to each other without the coordinator. A *binding* lets a remote control a
bulb directly; Zigbee2MQTT describes binding as working "without the intervention of
Zigbee2MQTT or any home automation software", and configures reporting on the target when a
binding is created so the target still reports the change [19]. Those commands never pass
through the host.

### Where the stack runs: coordinator firmware families

Every mainstream coordinator is a radio module running vendor firmware, driven by a host
protocol. The families differ in which side owns the network layer.

| Family | Vendor / chips | Host protocol | Status in Zigbee2MQTT (2026-12-01) |
| --- | --- | --- | --- |
| EmberZNet | Silicon Labs EFR32MG21/MG24, EM35x | EZSP over UART (ASHv2), SPI or CPC | recommended; `adapter: ember` [15] |
| Z-Stack | TI CC2652/CC1352, CC253x | ZNP over UART | recommended; `adapter: zstack` [16] |
| deCONZ | dresden elektronik ConBee/RaspBee | deCONZ serial protocol | recommended [14] |
| ZBOSS | Nordic nRF52840/5340, ESP32-C6 | ZBOSS NCP serial protocol | experimental [17] |
| ZiGate | ZiGate | ZiGate serial protocol | not maintained [14] |

**EmberZNet / EZSP.** The host runs the application layer; the NCP runs the EmberZNet PRO stack
and the PHY [21]. EZSP's protocol version must match on both sides: the host sends a version
command first after reset, and if the two disagree, operation cannot proceed [22]. The host must
also declare its endpoints on the NCP with `addEndpoint` [22]. Crucially, the NCP is not
passive: some decisions must be made faster than it can ask the host, so the host installs
policies in advance and is merely told afterwards [22]. Since EmberZNet 7.1.0 EZSP can also run
over CPC instead of UART [21]. Zigbee2MQTT lists EmberZNet 7.4.x through 9.1.x as supported, does
not support multiprotocol firmware, and has deprecated the `ezsp` adapter name in favour of
`ember` [15].

**Z-Stack / ZNP.** Z-Stack runs on the SoC and the application on an external host over UART,
through the Zigbee Network Processor (ZNP) interface [23]. Z-Stack 3.0.2 is TI's Zigbee 3.0
certified stack for CC2530/CC2538, while CC13xx/CC26xx parts use Z-Stack from the SimpleLink
SDK [32].

**ZBOSS.** The ZBOSS stack ships inside the NCP firmware as a binary and exposes a serialisation
protocol to a host library [24]. Zigbee2MQTT's adapter is experimental and lists what it cannot
do: change the channel without re-pairing every device, add install codes, produce backups, or
use Inter-PAN (needed for Touchlink) [17]. It reuses zigpy's ZBOSS implementation rather than
writing one [17], evidence that the serial protocol layer is separable from the application.

**RCP / Spinel.** Ziggurat takes the split further: the microcontroller runs OpenThread RCP
firmware, which manages the 802.15.4 radio and sends ACKs and nothing else, while the host does
encryption, routing, discovery and retries [25]. That makes the coordinator chip almost
interchangeable: any radio running OpenThread RCP should work, with Silicon Labs EFR32MG21/MG24
recommended [25].

**The two Home Assistant sticks.** Connect ZBT-1 (originally SkyConnect) is a Silicon Labs
EFR32MG21 supporting Zigbee 3.0 and Thread via a firmware change [29]. Connect ZBT-2, launched
2025-11-19, uses the EFR32MG24, adds an ESP32-S3 as USB controller, moves from 115,200 to
460,800 baud, and runs only one protocol at a time [28]. ZBT-1 production has ended, with
software support continuing [28], and ZHA now names ZBT-2 as its recommended coordinator [8].
Only zStack and EmberZNet adapters currently support Zigbee2MQTT's coordinator backup, and
Wi-Fi-connected network adapters are discouraged [14]; ZHA backs up the network automatically
and restores it onto Silicon Labs, Texas Instruments or ConBee/RaspBee adapters [8].

### ZHA and Zigbee2MQTT

Both projects own a network, interview devices, translate ZCL into something usable, and expose
it. They differ in where the translation lives and what a client talks to.

| | ZHA | Zigbee2MQTT |
| --- | --- | --- |
| Runtime | Home Assistant integration (Python, via zigpy) [6][8] | standalone Node.js gateway [10] |
| Zigbee stack | zigpy plus a radio library: bellows (EZSP), zigpy-znp, zigpy-deconz, zigpy-zigate, zigpy-xbee, zigpy-ziggurat [6] | zigbee-herdsman [10] |
| Device knowledge | quirks: a signature and a replacement, in Python [9] | converters: JavaScript definitions with model, vendor, fromZigbee, toZigbee, exposes, configure [11][12] |
| Extension point | quirk module matched when the device is discovered [9] | external converter file, opt-in since 2.11.0 [11][20] |
| What clients see | Home Assistant entities [8] | MQTT topics with JSON payloads [13] |
| Licence | ZHA Apache-2.0 [7]; zigpy GPL-3.0 [6] | not checked here |

Both stacks are hardware-independent: zigpy implements ZCL and ZDO state management and
delegates the vendor serial protocol to a radio library [6], and herdsman does the same job for
Zigbee2MQTT [10]. That seam is already open: ZHA can use Ziggurat as its radio through
zigpy-ziggurat [6][25].

The per-device layer is where the long tail lives. A ZHA quirk is matched on a *signature* — the
models information plus each endpoint's simple descriptor, including its input and output
clusters — and supplies a *replacement* descriptor plus custom clusters for devices that deviate
from ZCL; if any part of the signature differs from what the device reports, the quirk does not
apply [9]. A Zigbee2MQTT converter does the same job in JavaScript: it matches on `zigbeeModel`
or a fingerprint, declares the product name, and composes "modern extends" that bundle a
fromZigbee converter, a toZigbee converter and the exposes description [11][12].

External converters are a loaded gun, and Zigbee2MQTT has started treating them that way. From
2.11.0 (released 2026-06-01) they are disabled by default for new installations, load only
`.js`, `.cjs` and `.mjs` files from a fixed folder, and require `advanced.enable_external_js`;
in 2.0 to 2.10 they loaded with no setting at all [11][20]. They can still be written and
removed at runtime over MQTT [11]. The client surface is one JSON topic per device plus
`/set`, `/get` and `/availability`, with separate bridge topics for management [13].

### OTA updates

The OTA Upgrade cluster is `0x0019`, with an upgrade client (the device being upgraded) and an
upgrade server (the device holding images). The server signals availability, but Image Notify is
optional; clients poll with Query Next Image, and sleepy end devices must poll because they
cannot receive an unsolicited notification. The server keeps as little state as possible and the
client tracks which pieces it has received [1].

The host is the server. Zigbee2MQTT reads the device's manufacturer code, image type
and installed version, then looks the image up in an index — by default the Koenkk/zigbee-OTA
repository, with a separate downgrade index [18]. An index record carries `manufacturerCode`,
`imageType`, `fileVersion`, `fileSize`, `url` and `sha512`, plus optional constraints such as
minimum and maximum file version [30]. Zigbee2MQTT caps automatic checks at once per day,
publishes states `idle`/`available`/`scheduled`/`updating` with progress and remaining time,
estimates 10–100 minutes per device, defaults to 50-byte chunks with a 250 ms delay, and
re-interviews the device afterwards — which "may overwrite custom reporting intervals with the
default values" [18]. Downgrades are possible but devices may refuse them, and the installed
firmware cannot be backed up first [18].

ZHA enables OTA by default and ships providers for Ledvance, Sonoff, Inovelli and ThirdReality;
other manufacturers are supported but off by default because their updates may change or remove
functionality [8]. zigpy's own providers are IKEA, Inovelli, LEDVANCE/OSRAM, SONOFF/ITEAD and
ThirdReality, with local files supported for offline updates [6].

### What exists in Rust

- **Ziggurat** (zigpy organisation, Apache-2.0) is a Zigbee stack written in Rust that runs on a
  host or on an MCU. It implements 802.15.4, APS and NWK including cryptography, AODV routing,
  route discovery, source routing, joining and child-device handling, plus Zigbee Green Power
  reception and transmission. Its public API is a WebSocket server and the adapter is stateless:
  ZHA pushes all network configuration to it at startup. Zigbee R23 (4.0) support is planned but
  low priority [25].
- **zigbee-rs** (Apache-2.0/MIT) is a `no_std` stack with NWK, APS, security and a ZCL
  implementation covering revision 8, plus Zigbee Base Device Behavior. Its examples join a
  network as an end device, scan channels and sniff 802.15.4; I found no coordinator or NCP-host
  support in its README [26].
- **NCP host crates** exist but are young. `zigbee-bridge` 0.4.0 (MIT) is a complete Rust
  coordinator stack and MQTT bridge built from `zigbee-host`, `zigbee-zcl`, `zigbee-zdo`,
  `zigbee-ezsp`, `zigbee-ash`, `zigbee-znp`, `zigbee-deconz` and a simulator; its own maturity
  table says "0.x, not yet hardware-tested", and its roadmap still lists manufacturer-specific
  clusters, quirks, groups, scenes and binding over MQTT [27]. The `ezsp` crate (MIT, Paulmann
  Lighting) models EZSP frames and provides an actor-based client that serialises outbound
  access, correlates responses by sequence number and delivers callbacks on a separate channel,
  without implementing ASHv2 itself [31].

So Rust has a credible host-stack experiment and a credible NCP-client experiment, and no mature
equivalent of zigbee-herdsman-converters or zha-device-handlers. That last layer — per-device
knowledge — is what years of ZHA and Z2M work accumulated, and it cannot be imported without
taking the licence and maintenance burden with it.

## What it means for Totem

A Zigbee adapter in Totem is a tree, and the tree is not decorative: each level has different
state, different permissions and a different failure mode.

```text
zigbee.network                     one per coordinator: serial link, keys, join window, backup
├── zigbee.device.00124b0001020304 one per IEEE address: interview record, availability
│   ├── zigbee.endpoint.1          optional: clusters on that endpoint
│   └── zigbee.endpoint.2
└── zigbee.group.0x000b            a Zigbee group address, not a device
```

**The network adapter** owns what principle 8 says adapters own: the secure connection to the
mesh. That means the serial port and radio family, the network key, the extended PAN ID, the
channel, the join window, install codes and the coordinator backup [5][14][22]. It emits
network-level events — device joined, device left, interview started and finished, permit-join
changed — and nothing above it needs to know which radio family it is until a capability is
missing [15][17].

**The device adapter** is created from the interview: IEEE address, manufacturer, model, ZCL
version, power source, endpoints and their cluster lists [1][9]. It owns the device's parameters
(the latest value per attribute), its reporting configuration, its availability and its OTA
state. It is the natural unit for permissions, for flows and for audit.

**The endpoint** is the addressable unit inside a device, and the simple descriptor is per
endpoint [1]. Whether it deserves its own adapter is a product decision (see Open questions).

The event mapping is mechanical, which is the point:

| Zigbee fact | Totem event |
| --- | --- |
| attribute changed | `zigbee.attribute` with device, endpoint, cluster, attribute, value, and source (`report`, `read`, `optimistic`) |
| command sent | `zigbee.command` with cluster, command, arguments and delivery result |
| device joined or interviewed | `zigbee.device.joined`, `zigbee.device.interviewed` |
| device stopped answering | `zigbee.device.unreachable` with last-seen |
| firmware transfer | `zigbee.ota.progress`, `zigbee.ota.finished` |

A thing per device, with parameters named by cluster and attribute, is the same shape as a car
or a bank feed; no "light" type is needed in the core, because a light is a thing whose server
clusters include On/Off, Level and Color Control [1]. Two consequences push against Totem's
principles.

1. **"Everything emits events" has to be engineered.** A Zigbee device only reports what its
   reporting configuration says, plus what it is asked to read [1]. If Totem wants a light's
   state after a bound remote changed it, something must have configured reporting on the
   target, which is what Zigbee2MQTT does when it creates a binding [19]. The adapter should
   configure a default reporting profile at interview, and the core must distinguish "unchanged"
   from "unknown".

2. **Some flows live in the mesh.** A binding is a flow that executes on the devices themselves
   and never reaches the host [19]. Totem can model it as an external, read-only flow, but it
   cannot route it, observe it, or claim it in an audit trail.

## Design implications

1. **One radio adapter, one child adapter per device, keyed by IEEE address.** Never key on the
   16-bit network address: it is assigned by the parent at join time and is a routing detail [3].

2. **Persist the interview record as adapter state and version it.** Rebuilding a child adapter
   after a restart must not require re-pairing. The record is the descriptor plus cluster lists
   plus manufacturer and model strings, exactly what a quirk signature uses [9].

3. **Keep a raw capability map beside the typed one.** Store cluster, attribute and command IDs
   with direction and data type, and add typed accessors only for clusters Totem understands.
   Unknown attributes must pass through as opaque values rather than being dropped [1].

4. **Serialise commands per coordinator and expose backpressure.** One queue per radio, a small
   bounded number in flight, and a visible pending count. NCP buffers are finite and configured
   at firmware build time [22], and mature host clients serialise outbound access for exactly
   this reason [31]. A per-device rate limit keeps one chatty flow from starving the mesh.

5. **Treat reporting configuration as per-device state, and re-apply it after rejoin or OTA.**
   Track the intervals and reportable changes Totem set, re-apply them when a device comes back,
   and never silently overwrite intervals a user changed by hand — Zigbee2MQTT warns that its
   post-OTA reconfiguration can do exactly that [18].

6. **Emit availability explicitly, with a timestamp.** A sleepy end device is unreachable by
   design between polls [2]; "no event" must not become "off". Keep last-seen per device and let
   flows choose how stale is too stale.

7. **Make OTA its own adapter with an index and a job.** Image source, per-device job, progress
   and completion events, then a re-interview. The index format already separates identity
   (`manufacturerCode`, `imageType`, `fileVersion`) from delivery (`url`, `sha512`) [30][18].

8. **Surface bindings as read-only external flows.** Read them where the coordinator can, show
   them, and label them as not observable. Do not create bindings automatically as an
   optimisation, because the resulting behaviour bypasses permissions, audit and the event
   stream [19].

9. **Model Zigbee groups as things with multicast addressing, and mark their state as derived.**
   A group is one address that many devices listen to, with no device behind it to report
   state [1][19]. Optimistic state is acceptable if it is labelled.

10. **Put the radio behind a narrow trait and choose the fork deliberately.** A `RadioLink`
    boundary that takes frames and returns frames lets Totem start with an NCP host
    (`ember`/`zstack` style [15][16]) and add Spinel/Ziggurat later without touching the device
    adapters [25]. Writing a Zigbee stack is a multi-year project.

11. **Make the converter layer an adapter, not core code.** Device matching, exposes and command
    translation are data plus, occasionally, logic. Zigbee2MQTT's decision to disable external
    JavaScript by default shows the cost of treating that layer as arbitrary code [11][20];
    Totem should define a declarative format first and consider a sandbox later.

## Open questions

1. **Is the thing a device or an endpoint?** A two-gang switch is one radio with two On/Off
   servers [1]. Options: device as thing with endpoints as parameters (recommended), endpoint as
   thing (better for multi-gang and for wiring one gang to one flow), or both. Revisit when a
   real multi-gang case needs separate permissions.

2. **What does a group's state mean?** There is no group state in the mesh. Options: optimistic
   last-write (recommended, marked `derived`), poll every member after a group command (slow,
   noisy, wakes battery devices), or refuse to expose group state (correct but useless).

3. **Do we import Zigbee2MQTT converters or ZHA quirks?** Options: port the JavaScript converter
   model, port the Python quirk model, define a new declarative format, or run third-party code
   in a sandbox. Recommended: a declarative format with an escape hatch for manufacturer-specific
   clusters [1]. Importing either project's code conflicts with the "never copy code" principle,
   and zigpy's GPL-3.0 licence rules copying out in any case [6].

4. **Which Rust stack do we depend on?** Options: an NCP host crate and vendor firmware (fastest,
   but inherits firmware support matrices [15]), Ziggurat/Spinel (cleanest split, still young
   [25]), or our own stack (not realistic). Recommended: NCP host behind the radio trait now,
   with a time-boxed spike on Ziggurat once it reports stable hardware coverage.

5. **Who owns the coordinator backup?** Principle 8 says nothing is stored unless a storage
   adapter is installed, but without the network key and the coordinator's IEEE address devices
   must be reconnected. Zigbee2MQTT can currently back up a coordinator only from zStack and
   EmberZNet adapters [14], while ZHA backs up the network itself and restores it onto Silicon
   Labs, Texas Instruments or ConBee/RaspBee adapters [8]. Options: the Zigbee adapter keeps its
   own small key and backup store (recommended), or it requires a storage adapter before it will
   form a network.

6. **How much reporting do we configure by default?** Every configured attribute costs airtime
   and battery. Options: state plus power only (quiet, thin history), every reportable attribute
   (rich, wakes battery devices), or a per-device profile chosen at join. Recommended: a
   conservative default, visible and extendable per thing.

7. **Do we support Zigbee 4.0 / R23 now?** Ziggurat lists it as planned and low priority and
   notes that practically nothing user-visible changed [25]. Recommended: wait, and keep the ZCL
   version in the interview record so the decision can be made per device later.

## Sources

1. Zigbee Cluster Library Specification, 07-5123 revision 8, December 2019 (PDF, read via this
   mirror because csa-iot.org returned a bot challenge):
   https://etc.athom.com/zigbee_cluster_specification.pdf
2. Silicon Labs, Zigbee Fundamentals — Network Node Types:
   https://docs.silabs.com/zigbee/latest/zigbee-fundamentals/03-network-node-types
3. Silicon Labs, Zigbee Fundamentals — The Zigbee Stack:
   https://docs.silabs.com/zigbee/latest/zigbee-fundamentals/05-the-zigbee-stack
4. Silicon Labs, Zigbee Fundamentals — Zigbee Routing Concepts:
   https://docs.silabs.com/zigbee/latest/zigbee-fundamentals/04-zigbee-routing-concepts
5. Silicon Labs, Installation Code Overview:
   https://docs.silabs.com/zigbee/latest/using-installation-codes-with-zigbee-devices/01-installation-code-overview
6. zigpy README: https://github.com/zigpy/zigpy
7. ZHA README: https://github.com/zigpy/zha
8. Home Assistant, ZHA integration documentation:
   https://www.home-assistant.io/integrations/zha
9. zha-device-handlers README (quirks: signature and replacement):
   https://github.com/zigpy/zha-device-handlers
10. zigbee-herdsman README: https://github.com/Koenkk/zigbee-herdsman
11. Zigbee2MQTT, External converters:
    https://www.zigbee2mqtt.io/advanced/more/external_converters.html
12. Zigbee2MQTT, Support new devices:
    https://www.zigbee2mqtt.io/advanced/support-new-devices/01_support_new_devices.html
13. Zigbee2MQTT, MQTT Topics and Messages:
    https://www.zigbee2mqtt.io/guide/usage/mqtt_topics_and_messages.html
14. Zigbee2MQTT, Supported Adapters: https://www.zigbee2mqtt.io/guide/adapters/
15. Zigbee2MQTT, EmberZNet adapters:
    https://www.zigbee2mqtt.io/guide/adapters/emberznet.html
16. Zigbee2MQTT, zStack adapters: https://www.zigbee2mqtt.io/guide/adapters/zstack.html
17. Zigbee2MQTT, ZBOSS adapters: https://www.zigbee2mqtt.io/guide/adapters/zboss.html
18. Zigbee2MQTT, OTA updates: https://www.zigbee2mqtt.io/guide/usage/ota_updates.html
19. Zigbee2MQTT, Binding: https://www.zigbee2mqtt.io/guide/usage/binding.html
20. Zigbee2MQTT 2.11.0 release notes, 2026-06-01:
    https://github.com/Koenkk/zigbee2mqtt/releases/tag/2.11.0
21. Silicon Labs, EZSP-UART Host Interfacing Guide — Protocol Overview:
    https://docs.silabs.com/zigbee/latest/emberznet-serial-protocol-uart-host-interfacing-guide/01-protocol-overview
22. Silicon Labs, EZSP Reference Guide — EmberZNet Serial Protocol:
    https://docs.silabs.com/zigbee/latest/sisdk-ezsp-reference-guide/02-emberznet-serial-protocol
23. Texas Instruments, Z-Stack User's Guide — ZNP Interface:
    https://software-dl.ti.com/simplelink/esd/simplelink_cc13xx_cc26xx_sdk/latest/exports/docs/zigbee/html/zigbee/znp_interface.html
24. Nordic Semiconductor, ZBOSS NCP Host user guide:
    https://ncsdoc.z6.web.core.windows.net/zboss/3.11.6.0/zboss_ncp_host.html
25. Ziggurat README: https://github.com/zigpy/ziggurat
26. zigbee-rs README: https://github.com/zigbee-rs/zigbee-rs
27. zigbee-bridge README: https://github.com/pulzar-net/zigbee-bridge
28. Home Assistant blog, "The best gets better — Home Assistant Connect ZBT-2", 2025-11-19:
    https://www.home-assistant.io/blog/2025/11/19/home-assistant-connect-zbt-2
29. Home Assistant, Connect ZBT-1 product page:
    https://www.home-assistant.io/connectzbt1
30. Koenkk/zigbee-OTA README: https://github.com/Koenkk/zigbee-OTA
31. PaulmannLighting/ezsp README: https://github.com/PaulmannLighting/ezsp
32. Texas Instruments, Z-STACK tool page (Z-Stack 3.0.2 for CC2530/CC2538; Z-Stack in the
    SimpleLink CC13x2/CC26x2 SDK): https://www.ti.com/tool/Z-STACK
