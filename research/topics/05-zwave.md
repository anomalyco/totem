# Z-Wave and Z-Wave Long Range

## Summary

- Z-Wave is a sub-GHz mesh protocol: ITU-T G.9959 defines its radio and MAC layers, and its application layer is a library of command classes that a device supports, controls, or both [5][7][8].
- Z-Wave Long Range (LR) replaces the mesh with a star: 4,000 nodes, node IDs from 256, 100 kbps, up to +30 dBm, and inclusion only through SmartStart [1][3][12].
- Command classes are already a stacking system. Security 2, Supervision, Multi Channel, CRC-16, Multi Command and Transport Service all wrap another command class, and Z-Wave JS classifies them as encapsulation classes [8][21].
- Z-Wave JS is the mature open stack: a TypeScript driver, a WebSocket server that sends a state snapshot and then events, and clients such as Z-Wave JS UI and Home Assistant [14][15][16][40].
- S2 replaced S0's all-zero bootstrap key with ECDH over Curve25519 authenticated by a device-specific key and PIN, is mandatory for certification since April 2017, and still permits a downgrade to S0 [11][23][24][25].

## How it works

### Radio, mesh and Long Range

Z-Wave is a low-bandwidth, half-duplex protocol built to move short messages reliably, not to stream data [5]. ITU-T G.9959 specifies its physical, MAC, segmentation and LLC layers; the current edition was approved in January 2015 and is in force [5][7]. Radios are sub-GHz and region-specific, roughly 865–926 MHz [26]. A stick is sold for one region: Zooz lists 908.42 MHz for the US, Canada and Mexico, 868.42 MHz for the EU and 921.4 MHz for Australia and New Zealand [30].

A network has a HomeID and each node a NodeID, both assigned at inclusion by the primary controller [4]. Classic Z-Wave is a mesh. Other nodes repeat frames, the sender puts route information in the frame, and when known routes fail it can fall back to an explorer frame that records the path it takes [4]. Every frame is acknowledged, and after three failed transmissions the sender treats the link as down [4]. The address space holds 232 nodes [1][10].

Long Range is a fourth modulation and channel added to the same protocol: DSSS OQPSK at 100 kbps, a star topology in which every node talks directly to the controller, and LR nodes cannot route for classic nodes [1][12]. Addressing grows to 12 bits and 4,000 nodes [3]. The first implementation reached 1.6 km line of sight at +14 dBm; the specification allows up to +30 dBm and describes range of several miles [1]. LR nodes have IDs from 256, use their own security keys and can only be included through SmartStart [12]. Classic and LR devices share a controller, and Home Assistant presents them as two networks that can run at the same time [26][27]. LR became available for product development in December 2020 on Silicon Labs' 700 platform [2]; by August 2025 Nabu Casa describes it as available in North America and Europe [26].

### Command classes

The application layer is a set of command classes, each identified by a number [8]. The Z-Wave Alliance describes the library as "hundreds of command classes" [41]. The Z-Wave JS enum lists 125 IDs, 124 of them one byte, including two internal entries [8]. A sample of the ones a general platform meets first:

| Class | ID | What it carries |
| --- | --- | --- |
| Basic | 0x20 | the lowest common actuator command; Z-Wave Plus v2 requires actuators to support it [6][8] |
| Binary Switch | 0x25 | on and off |
| Multilevel Switch | 0x26 | level and dimming |
| Multilevel Sensor | 0x31 | measurements with a sensor type and scale |
| Meter | 0x32 | metered values such as energy and power |
| Thermostat Setpoint | 0x43 | target temperatures |
| Door Lock | 0x62 | lock and unlock, bolt state |
| Central Scene | 0x5B | button and scene events |
| Notification | 0x71 | alarm and event reports |
| Configuration | 0x70 | device parameters |
| Association | 0x85 | which nodes a device reports to |
| Multi Channel | 0x60 | endpoints inside one node |
| Security | 0x98 | S0 encapsulation |
| Security 2 | 0x9F | S2 key exchange and encapsulation |
| Supervision | 0x6C | confirmed execution with a status |
| Firmware Update Meta Data | 0x7A | over-the-air firmware update |
| Wake Up | 0x84 | wake notifications from sleeping nodes |
| Z-Wave Plus Info | 0x5E | role, device type and icon metadata |

Commands follow a Get, Set and Report pattern: a controller asks or commands, and the device answers or announces [43]. Each class has a version, and a node declares which classes it supports, which it controls, and at what version [8][10]. The Alliance publishes specification packages twice a year, labelled by year and A or B, and a released package does not become certifiable until it is implemented in the Certification Portal and the Compliance Test Tool [42].

Z-Wave JS groups classes into application, management, sensor, actuator and encapsulation sets, and annotates its application and actuator lists as coming from SDS13781 [8]. The encapsulation set is the interesting one: CRC-16, Multi Channel, Multi Command, Security, Security 2, Supervision and Transport Service all carry another command inside them [8]. A single lock command can therefore be Security 2 wrapping Supervision wrapping Multi Channel wrapping Door Lock (an illustrative stack, not a quoted frame). Supervision is what makes control trustworthy: the device reports success, working or failure, so the sender learns whether the command was executed rather than merely received [43].

### Inclusion, interview and the node model

Inclusion is a radio ceremony. The controller assigns the HomeID and NodeID, the joining node sends a Node Information Frame describing its capabilities, and the controller records neighbours for routing [4]. Under Z-Wave Plus v2, S2 and SmartStart are mandatory, every state change must be reported, OTA firmware update is mandatory, and capabilities may change, so a controller must be able to re-interview a node [6].

After inclusion, Z-Wave JS interviews the node and records the last completed stage: protocol information, node information, command classes, config-file overwrite, complete [10]. The interview is expensive and can take minutes to hours [10], and for sleeping nodes it can only proceed when they wake [10]. Its results are cached so a restart does not repeat it [18]. Node status is itself a state: unknown, asleep, awake, dead or alive [10]. Sleeping nodes answer only when they wake, so commands wait in a queue until the next Wake Up Notification — the new Rust host crate describes exactly this queue [39].

Older devices do not describe everything about themselves, so Z-Wave JS keeps per-device JSON files for associations, configuration parameters and firmware workarounds; a missing file does not mean a device is unsupported, because most functionality is exposed through command classes [13]. On 2026-12-01 the repository held 2,411 such files across 368 manufacturer directories [34].

### Z-Wave JS: driver, server and UI

| Piece | What it is | Notes |
| --- | --- | --- |
| `zwave-js` | TypeScript driver | Owns the serial port, transmission, node objects and network cache; MIT; 15.32.4 released 2026-11-19; Node 20 or newer [31][40][18] |
| `@zwave-js/server` | WebSocket wrapper | Exposes driver state and events to non-JavaScript clients; Apache-2.0; 3.12.0 released 2026-11-10 [14][32] |
| Z-Wave JS UI | Control panel and MQTT gateway | Express and socket.io backend that embeds the driver, Vue frontend; NVM backups, OTA updates, Zniffer, MQTT discovery; MIT; 11.27.1 released 2026-11-30 [15][33] |
| Home Assistant integration | Python client | Home Assistant → zwave-js-server-python → server → driver → stick [16] |

The driver assumes a single application is talking to it [10]; the server exists to share that state with several clients over a WebSocket [14]. Z-Wave JS UI is the other shape: a backend that owns a driver and serves its own frontend, not a client of the server [15]. On connect the server sends its version and schema range; the client replies with `initialize` and the schema version it supports; `start_listening` returns the full state — driver, controller and nodes — and every later message is an event tagged with its source (driver, controller, node or zniffer) [14]. If the driver is not ready, the server closes with code 1013 and the client retries [14].

Values are addressed by a value ID: command class, endpoint, property and optional property key, accompanied by metadata such as type, minimum, maximum, unit, readable, writable, secret and whether the value is state or an event [9]. This is Z-Wave's own generalisation of "a thing with parameters", and it is worth borrowing.

Transport can be a local serial port, a serial port proxied over TCP (115200 baud, 8N1, with no authentication — the docs restrict this to trusted networks), or an ESPHome Z-Wave proxy, which the docs prefer over raw TCP because frames are acknowledged locally [19][20]. A second radio in Zniffer mode captures frames for debugging [22].

### Security: S0, S2 and SmartStart

S0 dates from 2008 and uses AES-128 with CBC-MAC and OFB [23]. Its weakness is the bootstrap: the network key is exchanged encrypted with a fixed all-zero key, so anyone in radio range during inclusion can capture it [25]. The flaw was found in 2013 [23].

S2, released in 2016, replaces that bootstrap with ECDH over Curve25519, authenticated out of band by the DSK — a device key printed as eight five-digit groups — of which the user enters the five-digit PIN [11][17][21][23]. It defines three security classes with separate keys, Access Control, Authenticated and Unauthenticated, plus the legacy S0 key slot [11]. Silicon Labs describes up to three network keys and adds jamming detection [23]. S2 has been mandatory for new certifications since 2 April 2017 [23][24].

Backwards compatibility keeps S0 alive: an S2 device can still be included as S0, and an attacker in range during inclusion can force that downgrade [23][25]. The mitigations are user notification and opt-in backwards compatibility [23]. Z-Wave JS exposes inclusion strategies (default, force unsecure, S0 only) and reports `lowSecurity` with a reason when bootstrapping ends below the requested class [11]. Key grants and DSK/PIN entry go through application callbacks with a 240-second timeout [11].

SmartStart moves the ceremony earlier. The controller holds a provisioning list of DSK, granted security classes and protocol; when the device powers on it announces itself and is included automatically, with no button press and no PIN at that moment [11][17]. The list lives on the controller, not in the client [17].

The S2 command class itself is a key exchange: KEX report, public key, network key, verify, confirm, end [21].

### Controllers and hardware

The series differ mainly in memory, range and radio features. These are HomeSeer's vendor figures [28]:

| Series | Flash / RAM | Range claim | Security |
| --- | --- | --- | --- |
| 500 | 128 kB / 16 kB | 600 m | S2 |
| 700 | 256 kB / 32 kB | 1.0 mile | S2 |
| 800 | 512 kB / 64 kB | 1.5+ miles | S2 + Secure Vault |

Z-Wave JS is compatible with "all known 500, 700 and 800 series" controller adapters [40]. The 800 series is what current adapters use: SDK 8.1 targets Series 800 devices for both mesh and Long Range [6]. Three current adapters:

- Home Assistant Connect ZWA-2: 800-series chipset, Long Range, USB-C, $69 or €59, announced 2025-08-13; an ESP32-S3 acts as the USB controller, and classic and LR networks can run at once [26][27].
- Aeotec Z-Stick 7: 700-series, S2 and SmartStart [29].
- Zooz ZST39: 800-series Long Range stick, SDK 7.18.3, region-specific frequencies [30].

The controller's NVM can be backed up and restored. The radio is off during the operation, a restore can convert between NVM formats, and the docs warn that a failed restore may brick the controller [17]. Controller firmware can be updated over the wire, and node firmware over the air [17][26].

### Rust work

There is no production-grade Rust Z-Wave stack. Three data points:

- `rzw` 0.1.0 was published in August 2018, has 2,117 downloads, and has had no release since [36].
- `AlCalzone/zwave-rs`, by the author of Z-Wave JS, describes itself as "very, very, very, very barebones" and "not nearly ready for production use" [35].
- `pulzar-net/zwave-bridge` appeared in November 2026: MIT crates `zwave-serial`, `zwave-cc`, `zwave-security`, `zwave-host`, `zwave-bridge` and `zwave-sim`, at 0.2.2 [38][39]. The host crate covers S0 and S2 inclusion, SmartStart, the interview, a node store, wake-up queues, encapsulation and NVM backup, and exposes an event channel [39]. Its own comparison says 22 command classes against "nearly all of them" in Z-Wave JS and calls itself "0.x, not yet hardware-tested"; every controller it lists is marked "expected", meaning nobody has reported it working [37]. It reads Z-Wave JS's device files rather than keeping its own [37].

## What it means for Totem

### Adapters

Z-Wave is not one adapter. It is a stack of six, and each can be replaced without changing the layer above:

| Layer | Z-Wave equivalent | What it owns |
| --- | --- | --- |
| Transport | serial, TCP proxy, ESPHome proxy | bytes, framing, acknowledgement, reconnect [19][20] |
| Controller | Serial API session and the stick | HomeID, inclusion state, security keys, NVM, firmware [17] |
| Network | node table, routes, neighbours, Zniffer | topology or its absence, health, diagnostics [4][22] |
| Node | one Z-Wave node and its endpoints | identity, status, interview progress [10] |
| Command class | CC codecs and encapsulators | encode, decode, Security 2, Supervision, Multi Channel [8][21] |
| Value | value ID and metadata | typed state, units, writability, change events [9] |

```
clients (UI, MCP, CLI)
        │  snapshot, then events
   Totem Z-Wave adapter
        ├── network adapter (mesh or LR)
        ├── node adapter (one per node) ── endpoint adapters
        ├── command classes (Security 2 → Supervision → Multi Channel → app CC)
        └── controller adapter (inclusion, keys, NVM, firmware)
                 └── transport adapter (serial | TCP | ESPHome)
```

That is principle 2 almost literally: the stacked composition the principles describe is how Z-Wave already works.

### Things

- A controller thing: HomeID, series and firmware, RF region, Long Range support, inclusion state, provisioning entries [17].
- A network thing: mesh or Long Range, node count, health.
- A node thing, with endpoint child things: node ID, status, interview stage, granted security class, manufacturer and product [10][13].
- Values as parameters on the node or endpoint thing, keyed by the four-part value ID and carrying metadata [9].
- Associations as relations between node things, because "this device reports to that one" is a graph edge, not a flow [4][17].
- Central Scene and Notification payloads as events, not state: a button press is something that happened [8].

The temptation is to create device types — bulb, lock, thermostat. Z-Wave itself discourages that: the same functionality arrives through command classes, and a device can expose several at once [8][10]. Values plus metadata cover the long tail; a small set of normalised capabilities (on/off, level, colour, lock, temperature, battery) can sit on top for flows that do not want to know about command classes.

### Events

Illustrative names, since Totem has no schema yet:

- `zwave.node.added`, `zwave.node.ready`, `zwave.node.status.changed`
- `zwave.value.changed` with the value ID and metadata
- `zwave.interview.progress` and `zwave.interview.completed`
- `zwave.inclusion.state`, `zwave.inclusion.keys_requested`, `zwave.inclusion.dsk_required`, `zwave.inclusion.finished` with the low-security result [11]
- `zwave.network.route.changed`, `zwave.frame.received` (opt-in, Zniffer) [22]
- `zwave.firmware.progress` [17]

No event carries key material, a DSK or a PIN. Events carry identifiers and outcomes; the adapter keeps the secrets.

### Flows

- Turning on a light writes a value. The write is a transaction whose result arrives as an event, not a boolean return.
- Reacting to a button press subscribes to Central Scene events.
- Including a device is an interaction flow: it asks a human to press a button, grant keys or enter a PIN, waits up to 240 seconds, and branches on the result [11]. An agent can prepare the inclusion and handle the key grant, but it cannot press the button.
- SmartStart provisioning is a flow that writes a DSK and security classes to the controller; the actual inclusion happens later, when the device powers on, and the flow observes `node.added` [11][17].
- Polling a legacy sensor and receiving reports from a modern one are the same flow. The adapter decides whether to poll, per the value's metadata and the device's behaviour [9].

### Where it rubs against the principles

Principle 8 says the server knows nothing by default. Z-Wave needs durable state: the controller's NVM holds inclusion and keys, and the driver keeps an interview cache to avoid a restart that takes hours [17][18]. The stick can be the source of truth for the network, but keys cannot be re-derived — inferred from how S2 grants keys at inclusion and how NVM backup is used to move a network [11][17]. Losing them means re-including every device.

Principle 6 says generalise to things. Z-Wave is generalised at the command-class layer but not above it: it still has device classes, a mandatory Basic command for actuators, and manufacturer-specific parameters [6][13]. A Totem model should take the value layer as the general one and treat device classes as hints.

## Design implications

1. **Put the seam at the Serial API, not at "Z-Wave".** Build transport, controller, network, node, command-class and value adapters as separate units, with the Serial API session as the replaceable boundary. Then a Z-Wave JS sidecar and a native Rust host can sit behind the same node and value model, and flows never learn which one is running.
2. **Ship a Z-Wave JS sidecar before writing a native stack.** 2,411 device files, eight years of device quirks and the Plus v2 interview rules are the hard part, not the frame codec [13][34]. The driver is MIT and the server Apache-2.0 [31][32]. Run it out of process and speak its WebSocket protocol, so Node is an adapter implementation detail rather than a core dependency. Revisit when a Rust stack is hardware-proven [37].
3. **Use the four-part value ID as the stable parameter key.** Command class, endpoint, property, property key, plus metadata [9]. One node thing, endpoints as children, values as parameters. Add normalised capabilities beside it, not instead of it, and keep raw values addressable for the long tail.
4. **Model commands as transactions with explicit states.** Z-Wave already distinguishes acknowledged from executed, through Supervision and through the driver's set-value statuses [10][43]. Add `queued` for sleeping nodes, and expire commands that wait too long [39]. Never return a boolean from "turn on".
5. **Make inclusion an interaction, with a human in the loop.** Emit requests for a physical action, a key grant and a DSK/PIN, with the 240-second timeout and a low-security warning [11]. Default to S2 only and require an explicit opt-in for S0, matching Silicon Labs' recommended mitigation and Z-Wave JS's strategies [11][23].
6. **Keep keys, DSKs and PINs out of the event stream.** They belong to the controller adapter's credential store, and events carry only references. This is also the one place where "store nothing by default" needs an explicit exception, because a network cannot be rebuilt without them (inferred from [11][17]); decide it in the open rather than discovering it after a wipe.
7. **Treat Long Range as a property of the network, not a device type.** No routes, no neighbours, IDs from 256, SmartStart-only inclusion and two security classes [12]. Onboarding and diagnostics branch on it; flows should not care, but they must not assume mesh.
8. **Use snapshot plus subscription as the client contract, with a schema version.** The Z-Wave JS server sends full state to a new subscriber and events afterwards [14]. MCP, CLI and UI clients should get the same deal, so an agent that connects late does not have to replay history.
9. **Cache interviews in a storage adapter and make re-interview the fallback.** Never block startup on a full interview, and expose progress as events [10][18]. When storage is absent, say so and expect a slow first start rather than pretending the node is ready.
10. **Expose the radio as an observability adapter.** Zniffer frames, RSSI and route changes are valuable to a debugging agent, but they are noise in the default stream; make them opt-in [22].
11. **Back up NVM explicitly and never migrate automatically.** The docs warn that a failed restore may brick the controller [17]. A migration should require a backup, a confirmation and a spare stick, not a background job.

## Open questions

1. **Sidecar or native as the default?** Option A: ship Z-Wave JS as an out-of-process adapter and defer a native stack. Option B: build native on the new Rust crates now. Recommendation: A. It buys device coverage immediately, keeps the Rust core clean, and the Serial API seam leaves B open. The cost is a Node runtime on every Z-Wave host, which conflicts with the "small Rust core" story even though it does not violate any principle.
2. **How does principle 8 survive security keys?** Option A: a mandatory controller-state store holding keys and the provisioning list, even in a "store nothing" install. Option B: rely entirely on the stick's NVM and document that replacing the stick loses the network. Recommendation: A, small and adapter-owned, with the core still storing no events by default.
3. **USB sticks or a Totem One radio?** Option A: support USB sticks only in v1. Option B: build a hub with the radio and antenna in it. Recommendation: A. Sticks are cheap and replaceable, and the transport adapter can later point at a network-attached radio. Nabu Casa's argument for a separate antenna and base, rather than a stick in a USB port, is worth taking seriously for a hub [26].
4. **Who may approve S2 Access Control?** Option A: a human, always. Option B: an agent under policy. Recommendation: A for Access Control and DSK/PIN entry; an agent may grant Authenticated for sensors if the policy allows. This is a permissions decision, not a protocol one, and it belongs in the audit trail.
5. **Reuse Z-Wave JS's device files?** Option A: read the MIT-licensed JSON at runtime, as the Rust project does [37]. Option B: maintain a separate database. Recommendation: A, with attribution. The files are data, not code, and 2,411 of them are the accumulated answer to "which parameter is what" [34].
6. **Keep S0 at all?** Option A: support it behind an explicit, per-inclusion policy flag. Option B: refuse S0. Recommendation: A, default off. Legacy locks are the reason S0 still exists, and refusing it would strand devices that cannot be replaced [11][23].

## Sources

1. https://z-wavealliance.org/what-is-z-wave-long-range-how-does-it-differ-from-z-wave/
2. https://z-wavealliance.org/now-available-z-wave-long-range-enables-several-miles-range-with-thousands-of-nodes
3. https://z-wavealliance.org/z-wave-long-range-technology
4. https://docs.silabs.com/z-wave/latest/z-wave-networking-basics/
5. https://docs.silabs.com/z-wave/latest/z-wave-plus-v2-app-framework/03-z-wave-overview
6. https://docs.silabs.com/z-wave/latest/how-to-use-certified-apps-in-z-wave/04-sdk-and-framework-introduction
7. https://www.itu.int/itu-t/recommendations/rec.aspx?lang=en&rec=12399
8. https://github.com/zwave-js/node-zwave-js/blob/master/packages/core/src/definitions/CommandClasses.ts
9. https://github.com/zwave-js/node-zwave-js/blob/master/docs/api/valueid.md
10. https://github.com/zwave-js/node-zwave-js/blob/master/docs/api/node.md
11. https://github.com/zwave-js/node-zwave-js/blob/master/docs/getting-started/security-s2.md
12. https://github.com/zwave-js/node-zwave-js/blob/master/docs/getting-started/long-range.md
13. https://github.com/zwave-js/node-zwave-js/blob/master/docs/config-files/overview.md
14. https://github.com/zwave-js/zwave-js-server
15. https://github.com/zwave-js/zwave-js-ui
16. https://github.com/home-assistant/core/blob/dev/homeassistant/components/zwave_js/README.md
17. https://github.com/zwave-js/node-zwave-js/blob/master/docs/api/controller.md
18. https://github.com/zwave-js/node-zwave-js/blob/master/docs/api/driver.md
19. https://github.com/zwave-js/node-zwave-js/blob/master/docs/usage/tcp-connection.md
20. https://github.com/zwave-js/node-zwave-js/blob/master/docs/usage/esphome-connection.md
21. https://github.com/zwave-js/node-zwave-js/blob/master/docs/api/CCs/Security2.md
22. https://github.com/zwave-js/node-zwave-js/blob/master/docs/api/zniffer.md
23. https://embeddedcomputing.com/technology/security/security-and-backwards-compatibility-and-how-we-designed-z-wave-to-maintain-both
24. https://www.residentialsystems.com/news/mandatory-security-implementation-for-all-zwave-certified-iot-devices-takes-effect
25. https://www.pentestpartners.com/security-blog/z-shave-exploiting-z-wave-downgrade-attacks/
26. https://www.home-assistant.io/blog/2025/08/13/home-assistant-connect-zwa-2
27. https://www.home-assistant.io/connect/zwa-2
28. https://docs.homeseer.com/products/z-wave-series-500-700-800-comparison
29. https://aeotec.com/products/aeotec-z-stick-7/
30. https://www.support.getzooz.com/kb/article/1377-zst39-800-long-range-z-wave-stick-specs/
31. https://registry.npmjs.org/zwave-js/latest
32. https://registry.npmjs.org/@zwave-js%2Fserver/latest
33. https://registry.npmjs.org/zwave-js-ui/latest
34. https://api.github.com/repos/zwave-js/node-zwave-js/git/trees/master?recursive=1
35. https://github.com/AlCalzone/zwave-rs
36. https://crates.io/crates/rzw
37. https://github.com/pulzar-net/zwave-bridge
38. https://crates.io/crates/zwave-host
39. https://docs.rs/zwave-host/latest/zwave_host/
40. https://github.com/zwave-js/node-zwave-js
41. https://z-wavealliance.org/development-resources-overview/z-wave-command-classes
42. https://z-wavealliance.org/development-resources-overview/specification-for-developers
43. https://docs.silabs.com/z-wave/latest/z-wave-plus-v2-app-framework/07-command-classes
