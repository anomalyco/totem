# Commercial hub and assistant driver models

## Summary

- Three of the six are hub driver runtimes: SmartThings Edge (Lua on the hub), Hubitat (Groovy on the hub) and Homey (Node.js or Python, on a Homey Pro or in Homey Cloud). The other three are assistant device models: HomeKit services and characteristics, Google Home traits, and Alexa Smart Home interfaces.
- All six normalise a device into a vendor-owned vocabulary of state and commands, and it is closed or effectively closed: SmartThings custom capabilities are excluded from Works with SmartThings certification, Hubitat and Homey allow custom attributes or capabilities only their own platform understands, and Google and Alexa document no custom trait or interface.
- Packaging follows the same split: the hub platforms ship code to the hub, Google and Alexa ship an OAuth-protected cloud endpoint, and HomeKit ships accessory firmware that must be MFi-certified.
- Sandboxing is not one property: SmartThings uses a Lua sandbox with coarse device-type permissions, Hubitat a Groovy class allowlist with no per-app permissions, Homey process or container isolation with feature permissions, and Google and Alexa no vendor sandbox because the code runs in the developer's own cloud.
- The useful pattern is the adapter boundary, not the vocabulary: one translation adapter per ecosystem, mapping Totem schemas to vendor capabilities, traits or services, with presentation, pairing and packaging in the adapter manifest.

## How it works

Only three of the six run third-party code on hardware the vendor controls: SmartThings Edge drivers on a SmartThings hub in a Lua sandbox [1][5], Hubitat apps and drivers on the Hubitat hub in a Groovy sandbox [9], and Homey apps on a Homey Pro or in Homey Cloud [17][20]. HomeKit, Google Home and Alexa are device models: the code lives in accessory firmware or the vendor's cloud, and the platform handles discovery, state and control [23][26][30][38]. Totem sits at the hub layer, so the first three are peers and the last three are surfaces.

### SmartThings Edge: Lua drivers on the hub

SmartThings models every device as capabilities, and an Edge driver translates between that model and the device's protocol. On a command it builds the protocol message; when the device changes by other means it emits an attribute report [1]. One driver can cover a whole integration [1]. Drivers are Lua, and only Lua libraries are supported so packages run across hub architectures; the runtime exposes most of LuaSocket, including TCP, TLS, UDP and multicast [1].

A package holds Lua source under `src/`, profile YAML, `config.yaml`, and optional fingerprint and search-parameter files [2]. The manifest's permissions are only `lan`, `zigbee`, `zwave` and `discovery`, which the documentation calls "very broad" and limited to device types [2]. Profiles contain components that hold capabilities; multiple components model separate endpoints, and a capability cannot repeat inside one component [3]. Hub-connected devices use implicit profiles [3].

Capabilities are attributes plus commands with JSON Schema constraints, and the platform rejects values outside them [4]. The version field exists, but only version 1 is supported [4]. Custom capabilities live in a developer namespace and are excluded from Works with SmartThings certification, which otherwise requires a minimum capability set per product category [7][8]. Distribution goes through the cloud: the CLI packages and uploads, channels group and pin driver versions, and a hub keeps its installed version until reinstalled [1][6]. The sandbox is Lua with filesystem access removed and `require` reimplemented; platform features arrive only through libraries [5].

### Hubitat: Groovy apps and drivers in one sandbox

Hubitat is event-driven: apps subscribe to events and command devices, while drivers translate Zigbee, Z-Wave, Matter, LAN or cloud protocols into standard attributes and commands [9]. Apps are the automation unit, drivers the device unit, and both are Groovy in the same execution environment [9].

The sandbox has a fixed class allowlist: no user classes, no JARs, no threads, no `println()` or `sleep()`, and only listed Java and Groovy classes, including HTTP clients, mDNS, crypto and JOSE [9][10]. Those restrictions belong to the platform; nothing is declared per app.

Capabilities are defined by the platform, and an unknown capability raises an error [12]. The capability list specifies attribute types and ranges plus typed command parameters [11]. Drivers may also declare custom commands and attributes, so the standard vocabulary is not a hard limit [12]. The metadata block carries name, namespace, author, import URL, protocol fingerprints, and a `singleThreaded` flag that serialises calls to one driver instance [12].

Events carry value, unit, description, an `isStateChange` flag, and a `type` of `physical` or `digital` [13]. Drivers can create child devices, and changing a child's driver preserves its identity and data while clearing state [13]. Distribution is a bundle: one ZIP of apps, drivers and libraries from a local file or URL, optionally password-protected and marked private. Names and namespaces are unique, re-uploading overwrites, and install order defaults to libraries, drivers, apps [14]. No signing or review step is described [14].

### Homey: apps, drivers and Flow cards

A Homey app packages drivers. Each driver has a Driver class for pairing and Flow cards and a Device class for per-device logic, and every driver is instantiated at app start even when no devices are paired [19].

Capabilities are state. The app calls `setCapabilityValue()` on change and registers a capability listener for writes from Homey [15]. System capabilities cover common cases; custom capabilities of type boolean, number, enum or string are declared in the manifest with readability, writability, UI component, units and range [15].

Actions are a second vocabulary: Flow cards for triggers, conditions and actions, declared in the manifest, with device cards scoped to a driver and filterable by class and capabilities. Writing a custom capability automatically fires a trigger derived from its id [16]. The device class (`light`, `socket`, `lock`, or `other`) is what makes a device eligible for zone-wide cards and voice-assistant grouping [19].

The manifest is generated by Homey Compose and declares id, semantic version, compatibility range, runtime (`nodejs` or `python`, currently 3.14), platforms (`local`, `cloud`), SDK 3 and permissions [17][22]. Permissions cover Homey managers and radios, including the Web API, geolocation, LED ring, speech, 433 MHz, 868 MHz, IR, BLE, NFC and app-to-app. The API permission grants control of all of Homey, and new permissions do not update installed apps automatically [18]. The published list contains no network or egress permission.

On Homey Pro apps are "sandboxed and chroot'ed"; on Homey Cloud they run in a Docker container, where several app instances share one Node.js process, and removing an app on Pro kills the app process [20]. `homey app build` runs Compose and produces a tarball; `homey app publish` submits it for Test or Live release, and a first public release needs Athom certification [21][22]. Cloud apps also need a Verified Developer subscription, and only official brand integrations are approved [20].

### Apple HomeKit: services and characteristics, no driver runtime

The model is accessory, service, characteristic. An accessory is the physical device, a service groups one controllable feature, and a characteristic is a typed value with metadata [24][27]. Apple's Home app labels services as "accessories", so the user-facing word differs from the protocol word [24].

Services have required and optional characteristics, and Apple defines the types [27]. Characteristics carry a value, metadata and a property list covering readability, writability and notifications; a controller can subscribe to changes [25]. Manufacturers may define custom characteristic types, but only Apple's predefined services are controllable from the Home app and Siri [25][27]. A bridge accessory exposes multiple accessories, addressed by stable accessory and instance IDs that survive restarts [27][28].

The supported commercial route is MFi: licensees get the HAP specification, the accessory development kit, certification tools and the badge [23]. Software bridges exist outside it. HAP-NodeJS implements HAP as a library and states that it is not Apple-certified because certification is MFi-only, and Homebridge is a pluggable bridge built on it [26]. The sources reviewed describe no third-party driver package, runtime or sandbox inside the Home app: the code is accessory firmware, and the boundary is HAP pairing.

### Google Home: traits behind SYNC, QUERY and EXECUTE

A Google cloud-to-cloud integration is an OAuth-protected HTTPS fulfillment speaking four intents: `SYNC` for the device list, `QUERY` for state, `EXECUTE` for commands and `DISCONNECT` on unlink. The user's OAuth token arrives in the Authorization header [30].

`SYNC` returns devices with an immutable id, a device type, a trait list, a name and a `willReportState` flag that selects push through the real-time feed or polling with `QUERY`, plus per-trait attributes, device information and an opaque `customData` object of at most 512 bytes per device [31]. A trait supplies attributes for `SYNC`, states for `QUERY` and commands for `EXECUTE` [34]. Device types carry required and recommended traits, but the primer says any trait can be combined with any device type [33][37]. `EXECUTE` can target several devices and commands and returns a per-device `SUCCESS`, `PENDING`, `OFFLINE`, `EXCEPTIONS` or `ERROR` with resulting states where available [32].

`Report State` is required for submission: the integration pushes state to the Home Graph, which stores it per trait and overwrites the whole trait on every report [35]. A Local Home SDK path can add local fulfillment in TypeScript or JavaScript for all device types and traits except those using secondary user verification [36]. The trait list changes by deprecation, not extension: `ColorSpectrum` and `ColorTemperature` are deprecated in favour of `ColorSetting` [29]. Google also warns that account linking is moving into the Home app before 30 October 2026 [29].

### Alexa Smart Home: interfaces behind discovery

An Alexa smart home add-on is a cloud integration: the documented path runs code in AWS Lambda, links the customer's account with OAuth 2.0, and exchanges discovery and directives with Alexa [38]. Discovery starts with an `Alexa.Discovery.Discover` directive, and the add-on answers with endpoints that may be a physical device, a virtual device, a group such as a scene, or a software component [40].

Each endpoint declares versioned interfaces. Interfaces carry properties, directives and events, and discovery marks properties `retrievable` and `proactivelyReported` to say whether state can be read and pushed [40][41]. The current list includes `Alexa.PowerController` 3, `Alexa.EndpointHealth` 3.1 and some 1.0 interfaces [39]. The reference is a fixed list, and no custom-interface mechanism is documented.

Certification reviews policy, security, account linking, discovery, directive handling and response latency, and Amazon advises allowing at least five business days. Passing allows publication in the Alexa+ Store and precedes Works with Alexa device certification [42].

### The vocabularies compared

| Ecosystem | Unit | Shape | Actions | Extension | Versioning | Source |
| --- | --- | --- | --- | --- | --- | --- |
| SmartThings | Capability | Attributes and commands with types, units and constraints | Commands call handlers; attributes report state | Custom capabilities in a developer namespace; excluded from WWST | Capability version field, only 1 supported | [1][4][7][8] |
| Hubitat | Capability | Attributes and commands with types and ranges | Commands are driver methods; `sendEvent` updates attributes | Custom commands and attributes in the driver | Capability database version; no driver version | [11][12][13] |
| Homey | Capability plus Flow card | State only: boolean, number, enum, string | Writes go to a listener; Flow cards carry automation | Custom capabilities in the app manifest | App semver and compatibility range | [15][16][17] |
| HomeKit | Service and characteristic | Grouped characteristics with typed values | Write, read or subscribe | Custom characteristic types; only Apple services work in the Home app | HAP specification revisions | [24][25][27] |
| Google Home | Trait and device type | Trait attributes, states and commands | One command per trait in `EXECUTE` | None documented; fixed list | Trait deprecations | [29][33][34] |
| Alexa | Interface and endpoint | Properties, directives and events | One directive per interface, such as `TurnOn` | None documented; fixed list | Per-interface versions | [39][40][41] |

The shapes differ in where commands sit. SmartThings and Hubitat keep attributes and commands in one capability, so the vocabulary describes both directions [4][11]. Homey and HomeKit make state primary and treat a write or a listener as the action; Homey adds Flow cards as a second, automation-specific vocabulary [15][16][25]. Google and Alexa put commands inside the trait or interface, which makes their models read as RPC descriptions with a state side [32][41]. Units and ranges sit in the vocabulary in every case, not in the device instance [4][11][15][25][34].

### Packaging, distribution and sandboxing compared

| Ecosystem | Code runs | Package | Distribution | Review or signing | Isolation | Permission unit | Source |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SmartThings | Hub | Lua, profiles, config, fingerprints | CLI to cloud, channel to hub; version pinned | No driver review described; device certification separate | Lua sandbox, no filesystem, sockets allowed | `lan`, `zigbee`, `zwave`, `discovery` | [1][2][5][6][8] |
| Hubitat | Hub | Groovy source or ZIP bundle | Local file or URL; optional password | No signing or review described | Groovy class allowlist; no threads or JARs | Environment-wide, not per app | [9][10][14] |
| Homey | Homey Pro or Cloud | App folder; Compose manifest, build tarball | App Store or local install | Athom certification | Sandbox and chroot on Pro; Docker on Cloud | Feature and radio permissions | [17][18][20][21][22] |
| HomeKit | Accessory firmware | None; HAP server | MFi accessory sales | MFi certification | No third-party runtime | Not applicable | [23][26][27] |
| Google Home | Developer cloud, optional local app | HTTPS endpoint plus OAuth | Account linking, then `SYNC` | Report State required; test suite | No Google-side sandbox described | OAuth token per user | [30][31][35][36] |
| Alexa | Developer AWS Lambda | Lambda plus account linking | Certification, then store | Certification review | No Amazon-side sandbox described | OAuth token per user | [38][40][42] |

The hub platforms restrict what the language can do, not what the code can reach. SmartThings removes filesystem access but allows raw sockets under one broad network permission [1][2][5]. Hubitat blocks classes and threads, but its allowlist is the same for every app and includes HTTP, mDNS and crypto [9][10]. Homey isolates the app and gates radios and Homey APIs, yet the permission list has no network entry [18][20]. Google and Alexa do not sandbox the integration at all; their trust boundary is the OAuth grant and the certification review [30][38][42].

### What they agree on

- State is primary, and an event is a state change. Every platform has a notification path: attribute reports, hub events, capability updates, characteristic notifications, Report State and change reports [1][13][15][25][35][40].
- Commands are a separate channel with a weaker reliability model. SmartThings says to emit an attribute only after the device confirms, Hubitat describes commands as fire-and-forget with state arriving later, and Google's `EXECUTE` may return `PENDING` [43][9][32].
- A fixed vocabulary buys generic UI, voice grammar and cross-vendor automation, and caps what can be expressed. Most platforms add an escape hatch, and the escape hatch loses the generic behaviour: SmartThings custom capabilities are excluded from certification, Hubitat custom attributes are platform-local, HomeKit custom characteristics do not appear in the Home app, and Homey custom capabilities only fire Homey's own triggers [7][12][15][25].

## What it means for Totem

### Adapters

Each ecosystem becomes an adapter, in either direction. An inbound adapter consumes a vendor hub or cloud and emits Totem events: a Homey adapter subscribing to device state, or a SmartThings adapter reading capability reports. An outbound adapter presents Totem things: a HomeKit bridge exposing them as HAP accessories, or a Google adapter answering `SYNC`, `QUERY` and `EXECUTE`. The commercial hubs only do the first direction; Totem's rule that any adapter can be input, output or both is broader [1][30].

Stacking maps onto the vendor topologies. A Hue bridge adapter owns one adapter per light, a HomeKit bridge exposes several accessories through one pairing, and a Hubitat parent driver creates child devices [13][27]. The manifest should declare the parent-child relation, because grants must be a subset of the parent's and removing the bridge must remove its children.

The translation belongs in the adapter. A table maps `brightness@1` to SmartThings `switchLevel`, Homey `dim`, HomeKit `Brightness`, Google `Brightness` and Alexa `BrightnessController`, including units and enum values [4][15][25][34][39]. That table is data, versioned with the adapter and testable without a hub.

### Flows

Vendor Flow cards, traits and interfaces are output surfaces, not the flow engine. A Totem flow routes schemas; the vendor adapter translates at the edge. Homey's Flow cards and Hubitat's apps are automation layers built into those platforms, while Totem's flow engine is an adapter, so the ecosystem adapters should not smuggle vendor automation semantics into the device mapping [9][16].

Vendor automations are opaque: the sources reviewed document how to create flows and apps, not a portable export format, so Totem should not promise to import a Homey Flow or a Hubitat app. Recreating common patterns is a migration tool, not part of the adapter contract.

### Events

Every vendor state change becomes a Totem event, and every vendor command becomes a request with a confirmation. The mapping is not one-to-one in reliability: a SmartThings driver is told to emit only after confirmation [43], a Hubitat command is fire-and-forget and may never produce an event [9], and a Google `EXECUTE` may return `PENDING` [32]. The adapter must translate those into Totem's request, confirmation and rejection outcomes rather than pretend every command succeeded.

Provenance already exists in a thin form. Hubitat distinguishes `physical` from `digital` events [13], and Google and Alexa let an integration declare whether it reports state proactively [31][40]. Totem's provenance enum and causality envelope generalise both; the adapter should fill them from what the vendor knows rather than defaulting everything to `adapter`.

### Things

A Totem thing is a set of schemas; a vendor device type, class or category is presentation. The vendor models show why the separation matters. Homey's class decides eligibility for zone-wide Flow cards and voice grouping [19], SmartThings' category decides the icon and certification requirements [3][8], and Google's device type decides the grammar [37]. None of those taxonomies can describe a car, a bank feed or an LLM without a stretch, which is the case Totem's schema model is meant to cover.

Vendor identity must stay in the adapter. SmartThings device ids, Hubitat device network ids, Homey device data ids, HomeKit accessory and instance ids, Google's immutable device id and Alexa's endpoint id are platform-local handles [13][19][28][31][40]. Totem's stable id is the one routes, grants and history point at, so a vendor re-pair or a bridge restart must not mint a new Totem identity.

## Design implications

1. Keep the vocabulary out of the core. Ship a schema catalogue as a built-in adapter with entries such as `brightness@1` and `temperature@1`; the core should know only that schemas exist, not what a light is. All six platforms put their vocabulary in the platform, which is the coupling Totem's principles forbid [4][11][15].

2. Make every ecosystem mapping a data file. One table per adapter, covering schema to vendor unit, range, enum and command name, versioned with the adapter and exercised by a conformance test. Google's trait deprecations and Alexa's per-interface versions are the failure mode this avoids [29][39].

3. Add a presentation schema rather than a device class in the core. A `presentation@1` carrying class, category, icon hint and voice synonyms gives SmartThings, Homey, Google and Alexa what they need without putting "light" in core source [3][19][37].

4. Model commands as requests with correlation ids, and map vendor acknowledgements honestly. Treat attribute reports, `sendEvent` results, characteristic notifications and `EXECUTE` statuses as confirmations or failures, and do not emit a success event before the device confirms [1][13][32][43].

5. Carry provenance and physical-versus-digital origin on events. Reuse the useful part of Hubitat's event model and the proactive flags of Google and Alexa, so a flow can tell a wall switch from an automation and an agent can avoid loops [13][31][40].

6. Put schemas, grants, egress, presentation and pairing in the adapter manifest, and gate updates on a capability diff. Homey's permission review and SmartThings' channel model show the two halves: declared capabilities and pinned versions [18][6].

7. Package adapters as signed artefacts with channels and pinned versions. SmartThings channels are a good model for beta and stable tracks with an explicit installed version [6]; Hubitat bundles show the failure mode of unsigned ZIPs with overwrite-on-name semantics [14].

8. Do not treat a language sandbox as a security boundary. The three hub runtimes restrict syntax and libraries while leaving broad network reach [1][5][10][18], so Totem's grants must cover egress, radios and filesystem, and untrusted adapters should default to WASM or a separate process rather than an in-process interpreter.

9. Give pairing and commissioning a first-class contract. Every ecosystem needs a human step: a HomeKit setup code, OAuth consent for Google or Alexa, a SmartThings fingerprint match, a Homey pairing view [2][19][27][30][38]. A `pairing.request` event with an `ask` grant lets an agent start the process and a person finish it without a special code path.

10. Flatten at the assistant edge and keep topology inside Totem. Google and Alexa address a flat endpoint list, while HomeKit bridges and Hubitat parent-child keep the tree [13][27][40]. Expose stable leaf ids to assistants and keep the parent relation as Totem metadata, so a re-pair does not break the assistant's view.

## Open questions

1. **Where does presentation live?** Options: a core field, which violates the no-device-words rule; a built-in `presentation@1` schema in the catalogue; or per-adapter manifest data only. Recommendation: the schema plus a manifest default, so one thing can be presented differently to different ecosystems without changing its identity.

2. **How should composite things be exposed to assistants that flatten?** Options: one endpoint per leaf, one endpoint per group where the ecosystem allows it, or a hub endpoint with child relationships. Recommendation: leaves plus explicit relations, matching HomeKit's bridge behaviour and avoiding vendor-specific grouping [27][40].

3. **Should Totem implement HAP itself?** The specification and certification are MFi-only, and the independent implementation states it is not Apple-certified [23][26]. Options: clean-room HAP, an external bridge, or Matter only. Recommendation: Matter first; HAP through an external bridge adapter until legal review says otherwise.

4. **Who hosts the OAuth endpoints Google and Alexa require?** Options: each cloud adapter, a Totem relay, or a user-supplied provider. Recommendation: the adapter hosts it, with the core storing only the resulting grant, because principle 8 keeps credentials and remote accounts in adapters [30][38].

5. **How does an agent finish a pairing that needs a human?** Options: print instructions, suspend a `pairing.request` event on an `ask` grant, or force pairing into a UI. Recommendation: the event with `ask`, so the audit trail shows who approved what and the agent can retry.

6. **Do we need vendor-private schemas?** Options: reject what the catalogue cannot express, allow namespaced private schemas, or emit opaque payloads. Recommendation: namespaced private schemas, excluded from portable flows and marked in the manifest, mirroring the escape hatches the vendors provide [7][12][15].

7. **How does an adapter answer "can you push?"** Google's `willReportState` and Alexa's `proactivelyReported` force a yes or no, while Totem hides push versus pull [31][40]. Recommendation: derive the answer from the routes and clock the adapter has, and record the derived value in the manifest so it is testable.

## Sources

1. https://developer.smartthings.com/docs/devices/hub-connected/edge-architecture
2. https://developer.smartthings.com/docs/devices/hub-connected/driver-components-and-structure
3. https://developer.smartthings.com/docs/devices/device-profiles
4. https://developer.smartthings.com/docs/devices/capabilities/
5. https://developer.smartthings.com/docs/edge-device-drivers/global_environment.html
6. https://developer.smartthings.com/docs/devices/hub-connected/driver-channels
7. https://developer.smartthings.com/docs/devices/capabilities/custom-capabilities
8. https://developer.smartthings.com/docs/certification/required-capabilities
9. https://docs2.hubitat.com/en/developer/overview
10. https://docs2.hubitat.com/en/developer/allowed-imports
11. https://docs2.hubitat.com/en/developer/driver/capability-list
12. https://docs2.hubitat.com/en/developer/driver/definition
13. https://docs2.hubitat.com/en/developer/driver/driver-object
14. https://docs2.hubitat.com/en/user-interface/developer/bundles
15. https://apps.developer.homey.app/the-basics/devices/capabilities
16. https://apps.developer.homey.app/the-basics/flow
17. https://apps.developer.homey.app/the-basics/app/manifest
18. https://apps.developer.homey.app/the-basics/app/permissions
19. https://apps.developer.homey.app/the-basics/devices
20. https://apps.developer.homey.app/guides/homey-cloud
21. https://apps.developer.homey.app/app-store/publishing
22. https://apps.developer.homey.app/the-basics/getting-started/homey-cli
23. https://developer.apple.com/homekit/specification/
24. https://developer.apple.com/documentation/homekit/hmservice
25. https://developer.apple.com/documentation/homekit/hmcharacteristic
26. https://github.com/homebridge/HAP-NodeJS
27. https://github.com/homebridge/HAP-NodeJS/wiki/HomeKit-Terminology
28. https://github.com/homebridge/HAP-NodeJS/blob/latest/src/lib/Accessory.ts
29. https://developers.home.google.com/cloud-to-cloud/traits
30. https://developers.home.google.com/cloud-to-cloud/primer/intents
31. https://developers.home.google.com/cloud-to-cloud/intents/sync
32. https://developers.home.google.com/cloud-to-cloud/intents/execute
33. https://developers.home.google.com/cloud-to-cloud/primer/device-types-and-traits
34. https://developers.home.google.com/cloud-to-cloud/traits/brightness
35. https://developers.home.google.com/cloud-to-cloud/integration/report-state
36. https://developers.home.google.com/local-home
37. https://developers.home.google.com/cloud-to-cloud/guides
38. https://developer.amazon.com/en-US/docs/alexa/smarthome/understand-the-smart-home-skill-api.html
39. https://developer.amazon.com/en-US/docs/alexa/device-apis/list-of-interfaces.html
40. https://developer.amazon.com/en-US/docs/alexa/smarthome/discovery.html
41. https://developer.amazon.com/en-US/docs/alexa/device-apis/alexa-powercontroller.html
42. https://developer.amazon.com/docs/alexaplus/smarthome/add-on-certification.html
43. https://developer.smartthings.com/docs/devices/hub-connected/first-lua-driver
