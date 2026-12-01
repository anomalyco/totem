# MQTT as a universal adapter bus, with ESPHome's native API

## Summary

- MQTT is a thin publish/subscribe transport: topics, three QoS levels, retained messages, last wills, and in version 5 correlation data for request/response. It carries no schema; every schema here is a convention layered on top [31][1][12][14].
- Home Assistant MQTT discovery is the closest thing to an interoperability layer, but it describes Home Assistant entities, not general things [1].
- Zigbee2MQTT, Tasmota, Homie and Sparkplug B define four different contracts over MQTT: JSON state plus `/set` and `/get`; a command/state/telemetry triad; a typed device tree with lifecycle states; and an industrial birth/death metric protocol [2][8][12][14].
- ESPHome's native API is the counter-example: a stateful protobuf-over-TCP RPC connection per device, optionally Noise-encrypted, with entities enumerated once and states pushed. Home Assistant prefers it to MQTT for ESPHome devices [18][19][20][21][22].
- The Rust ecosystem is usable but split on MQTT 5: `rumqttc` supports 3.1.1 and 5, the embeddable `rumqttd` broker is 3.1.1-only, and `ntex-mqtt` is a client-server framework rather than a packaged broker [24][25][27][28].

## How it works

### MQTT in brief

MQTT 5.0 is an OASIS Standard dated 7 March 2019. It defines client-server publish/subscribe over TCP with three delivery guarantees, retained messages, will messages published by the broker when a connection closes abnormally, and request/response through a response topic plus correlation data [31]. Topics are opaque strings and payloads are unconstrained: the protocol supplies delivery, not meaning.

### Home Assistant MQTT discovery

The Home Assistant (HA) MQTT integration is a client to a broker; it does not implement one. Its documentation recommends the Mosquitto broker app and states that the broker must support MQTT protocol version 5; ActiveMQ and the RabbitMQ MQTT plugin are unsupported [1].

Discovery is a topic grammar plus a JSON payload. The topic is `<discovery_prefix>/<component>/[<node_id>/]<object_id>/config`; the prefix defaults to `homeassistant`, and `component` is a supported MQTT platform (`sensor`, `binary_sensor`, `light`, `climate` and so on) or the special value `device` [1]. There are two shapes [1]. Single-component discovery publishes one config per entity and needs only the component's required options; `unique_id` is optional there, but without one Home Assistant does not add the item at startup and does not link an entity to a device. Device discovery publishes one config at `<prefix>/device/<object_id>/config`, must include `device` and `origin` mappings, and lists components under `components` (each with a `platform` and, for entity components, a `unique_id`) plus optional `child_devices` [1].

The payload is JSON, validated like a `configuration.yaml` entry except that unknown keys are ignored [1]. Keys may be abbreviated to save memory, and a base topic `~` can stand in for the common prefix of `*_topic` values [1]. A config may be retained or republished when Home Assistant announces itself; Home Assistant publishes a birth message on `homeassistant/status` by default [1].

Liveness is separate from state. A config can list availability topics with `availability_mode` `all`, `any` or `latest` and default payloads `online` and `offline`; the documented pattern is a device birth message plus a broker-side will, so a dropped device becomes unavailable [1]. Devices nest: `via_device` names "a device that routes messages between this device and Home Assistant, like a hub or a bridge", which is how Home Assistant draws the topology [1].

Payload fields can be templates: the documented example uses `{{ value_json.temperature }}`, and command templates exist [1]. Config keys also carry HA semantics such as `device_class` and `unit_of_measurement`, which belong to its entity model, not a general capability schema [1]. The documentation warns that retained configs become "ghost entities" that return after a device is gone and can cause excessive load [1].

### Zigbee2MQTT

Zigbee2MQTT (Z2M) is a Zigbee bridge that exposes devices over MQTT, with a base topic that defaults to `zigbee2mqtt` [2].

| Topic | Direction | Payload |
| --- | --- | --- |
| `<base>/<friendly_name>` | bridge to clients | current properties as a JSON object, always JSON [2] |
| `<base>/<friendly_name>/set` | clients to bridge | JSON property writes, or `/set/<property>` with a raw payload [2] |
| `<base>/<friendly_name>/get` | clients to bridge | a read request such as `{"state": ""}`; the answer arrives on the state topic [2] |
| `<base>/<friendly_name>/availability` | bridge to clients | online or offline, when availability is configured [2] |

The `bridge` namespace is the control plane: `bridge/state` is retained and carries online/offline, `bridge/devices` and `bridge/groups` are retained inventories, `bridge/event` carries join, interview, announce and leave events, and requests go to `bridge/request/<action>` with replies on `bridge/response/<action>` [2]. A reply has a `status` of `ok` or `error`, a `data` object and an optional `error`; a request may carry a `transaction` value that the reply echoes for correlation [2].

Capabilities are described by an `exposes` array in `bridge/devices`. Generic types are `binary`, `numeric`, `enum`, `text`, `composite` and `list`; specific types include `light`, `switch`, `cover` and `climate`. Every expose has a `type`; non-composite generic types have a `name`, a `property` naming the state key and an `access` bitmask where bit 1 means published state, bit 2 means writable through `/set` and bit 3 means readable through `/get`; specific and composite types list their parts under `features` [3]. That is a typed capability schema, unlike an HA entity config.

For Home Assistant, Zigbee2MQTT publishes its own discovery messages at `<discovery_topic>/<type>/<ieee_address>/<object_id>/config`, retained with QoS 1. The discovery topic defaults to `homeassistant` and the Home Assistant extension is documented as disabled by default [5][6]. The integration guide describes the result as normal MQTT discovery, including device-registry linkage and MQTT device triggers for button actions [4]. The latest release is 2.14.3, published 1 November 2026 [7].

### Tasmota

Tasmota uses a command/state/telemetry dialect. The default `FullTopic` is `%prefix%/%topic%/`, with prefixes `cmnd`, `stat` and `tele`; commands go to `cmnd/<topic>/<command>` with the parameter as payload, replies arrive on `stat/<topic>/RESULT` and on the command's own state topic, and telemetry goes to `tele/<topic>/...` every `TelePeriod`, five minutes by default [8][9]. Tasmota uses MQTT 3.1.1 by default; MQTT 5.0 is an optional compile-time feature, and a v5 build falls back to 3.1.1 once if the broker explicitly reports v5 unsupported [8].

Command names are not a parameter schema. `POWER toggle`, `Status 8` and `SetOption...` have their own payload grammar, and the state keys they produce are a separate namespace [8]. Home Assistant MQTT discovery was removed from all Tasmota builds and development is halted [9]. The supported path is the separate Home Assistant Tasmota integration, which also runs over MQTT but uses Tasmota's own native discovery: it requires a broker, the Home Assistant MQTT integration, Tasmota 9.2 or later, and `SetOption19 0` [10]. The latest release is v16.0.0, published 16 October 2026 [11].

One broker can therefore carry HA-style discovery and a vendor-specific scheme interpreted by a vendor integration; a Totem adapter cannot assume everything appears under `homeassistant/#`.

### Homie 5

Homie is an MQTT convention with an explicit information model. Version 5.0.0 was released on 11 May 2025 [12]. The root topic is `homie/5/`; the domain is configurable but the major-version segment is fixed [12].

The model is device → node → property. A device publishes `$state`, a required `$description` JSON document and optionally `$log` [12]. The description carries a document version that must change whenever the document changes, the device name and type, its nodes, and its place in a parent/child tree through `root`, `parent` and `children` [12]. Properties are typed (`string`, `integer`, `float`, `boolean`, `enum`, `color`, `datetime`, `duration`, `json`) and carry `settable`, `retained` and `unit` [12].

`$state` takes one of `init`, `ready`, `disconnected`, `sleeping` or `lost`. The last will must set the root device's state to `lost`; a child is considered lost when its root is lost, so a controller must watch both [12]. The description may only change while the device is in `init`, `disconnected` or `lost`, which gives controllers a stable schema while the device is `ready` [12]. Auto-discovery is a wildcard subscription to `+/5/+/$state` [12].

Transport rules are stricter than typical MQTT use: all messages are retained unless stated otherwise, QoS 2 is recommended, writes to `/set` are non-retained, and there is no request/response — the FAQ says "How do I query/request a property? You don't" [12]. A controller either waits for the next value or writes a settable property to provoke an update [12].

### Sparkplug B

Sparkplug is the industrial-IIoT answer to the same problem. Version 3.0.0 was released on 21 October 2022; version 4.0 is in development [13][17]. The namespace is `spBv1.0` and the topic is `namespace/group_id/message_type/edge_node_id/[device_id]` [14]. The message types are `NBIRTH`, `NDEATH`, `DBIRTH`, `DDEATH`, `NDATA`, `DDATA`, `NCMD`, `DCMD` and `STATE` [14].

State management is the point. An edge node publishes an `NBIRTH` with its metrics' names, aliases, datatypes and metadata; later `NDATA` messages may carry only aliases [16]. A sequence number runs 0 to 255 and wraps, and a separate `bdSeq` in the will runs 0 to 255 so consumers can detect a restart [15]. `NBIRTH` and `DBIRTH` are QoS 0 and must not be retained; the will-based `NDEATH` is QoS 1 and also not retained [15]. A host publishes `spBv1.0/STATE/<host_id>` as JSON with `online` and a millisecond timestamp, at QoS 1 and retained [14][15].

The payload is Google Protocol Buffers with metrics carrying name, alias, timestamp, datatype and metadata [16]. It assumes an edge node owns a set of devices, and commands are metric writes on `NCMD`/`DCMD` topics [14]. It is powerful but rigid: the group/edge/device hierarchy and metric model are fixed.

### ESPHome's native API

ESPHome devices do not need MQTT. The native API is a custom TCP protocol using Protocol Buffers, listening on port 6053 by default [18]. Each message is framed as a zero byte, a varint body length, a varint message type, then the protobuf body [19]. With encryption enabled, the connection runs `Noise_NNpsk0_25519_ChaChaPoly_SHA256` using a 32-byte, base64-encoded pre-shared key [18][20].

The RPC surface is entity-oriented. A client sends `HelloRequest`, enumerates entities with `ListEntitiesRequest` and the per-domain responses, subscribes with `SubscribeStatesRequest`, and receives `*StateResponse` messages. Commands are per domain (`SwitchCommandRequest`, `LightCommandRequest`, `ClimateCommandRequest`, `CoverCommandRequest`), with `ExecuteServiceRequest` for user-defined actions and `HomeassistantActionRequest` for calls back into Home Assistant [19]. Password authentication was removed in ESPHome 2026.1.0; the Noise PSK is the supported credential [19].

Home Assistant's integration is a client of this API. It keeps a persistent connection per device, receives state changes as they happen rather than polling, reconnects automatically, handles sleepy devices and uses mDNS when available [21]. Setup asks for host, port (default 6053) and the Noise PSK, and devices can be auto-discovered [21]. A device may call Home Assistant actions, but only after the user enables that per device; the protocol also lets it subscribe to Home Assistant entity states [19][21].

ESPHome still supports MQTT, but its documentation says that when connecting to Home Assistant the native API is preferred and MQTT "is not needed" [22]. The latest release is 2026.11.1, published 25 November 2026 [23].

### Rust MQTT libraries

| Crate | Version (published) | Role | MQTT versions | Notes | Licence |
| --- | --- | --- | --- | --- | --- |
| `rumqttc` | 0.25.1 (2025-11-21) | client | 3.1.1 and 5 | pure Rust, tokio, TLS, WebSocket [24][26] | Apache-2.0 [24] |
| `rumqttd` | 0.20.0 (2025-09-29) | embeddable broker | 3.1.1 only; MQTT 5 unchecked | QoS 0/1/2, TLS, retained, will [25][26] | Apache-2.0 [25] |
| `ntex-mqtt` | 10.0.2 (2026-11-16) | client and server framework | 3.1.1 and 5 | QoS 0/1/2, TLS, WebSocket, routing [27][28] | MIT OR Apache-2.0 [27] |
| `paho-mqtt` | 0.14.0 (2026-03-26) | client | via Paho C | official Paho binding; C dependency [29] | EPL-2.0 [29] |
| `minimq` | 0.13.6 (2026-11-20) | embedded client | 3.1.1 and 5 | allocation-free [30] | MIT [30] |

MQTT 5 support is not uniform: a v5 client can negotiate down to a v3 broker, but rumqttd lists no MQTT 5 support [25][26]. rumqttd is also the only broker here, and it has had no release since September 2025 [25].

### Comparison

| Convention | What it models | Schema | Liveness | Control | Main cost |
| --- | --- | --- | --- | --- | --- |
| HA MQTT discovery | entities grouped into devices | per-platform keys, templates | availability and will | command topics | HA-shaped and template-heavy [1] |
| Zigbee2MQTT | devices and groups | typed `exposes` with access bits | availability, bridge state | `/set`, `/get` | vendor-specific control plane [2][3] |
| Tasmota | one device with topic triad | none on the wire | `tele/.../LWT` | `cmnd/...` | commands are not parameters [8][9] |
| Homie 5 | device tree | JSON `$description`, typed | `$state`, parent inheritance | `/set` | no actions, no request/response [12] |
| Sparkplug B | edge nodes, devices, metrics | protobuf announced at birth | birth/death, sequence | metric writes | rigid and industrial [14][16] |
| ESPHome native API | HA-domain entities | protobuf messages | TCP connection | per-domain RPCs | fixed domains, point-to-point [18][19][21] |

## What it means for Totem

### Adapters

MQTT belongs at the edge, as a transport adapter. A single `mqtt` adapter owns the connection, credentials, session, subscriptions and retained-snapshot handling; it emits raw topic/message events and accepts publishes. Convention and vendor adapters sit on top:

- `ha-mqtt-discovery` subscribes under the discovery prefix, expands abbreviations and `~`, and creates one thing per component, with the device mapping as parent [1].
- `zigbee2mqtt` owns the bridge topics, the `/set` and `/get` data plane, the retained inventories and the request/response control plane [2].
- `tasmota` maps command names and state keys; it cannot be a pure parameter adapter because its grammar is not a property schema [8].
- `homie` maps `$description` and the node/property tree and uses `$state` for liveness [12].
- `sparkplug-b` maps group/edge/device/metric, birth/death and aliases [14][16].
- `esphome` is a separate device adapter: one persistent protobuf connection per device, domain messages mapped to parameters and commands, PSK held by the adapter [18][19][21].

A Zigbee bulb is therefore an MQTT transport, a Zigbee2MQTT bridge adapter, a device adapter and a component adapter for each entity; Homie's parent/child tree and HA's `via_device` have the same shape [1][12].

For MQTT devices the Home Assistant compatibility bridge does not need Python at all: it can subscribe to `homeassistant/#` and `tasmota/discovery/#` and translate configs into things [1][10]. The limit is that HA discovery is not a complete capability model, so it still needs per-platform mapping and a template policy.

### Things

Identity comes from HA `unique_id` and device identifiers, Z2M `ieee_address`, the Homie device ID, Sparkplug group/edge/device/metric, or ESPHome device plus entity key [1][2][12][14][19]. Parameters come from HA platform keys, Z2M `exposes`, Homie typed properties, Sparkplug metrics or ESPHome entity states [1][3][12][16][19]. Parenthood comes from `via_device`, group membership, Homie `root`/`parent` or the Sparkplug edge node [1][2][12][14]; liveness from availability topics, `$state`, birth/death or the TCP connection [1][2][12][15][21].

A Totem thing should therefore have an adapter-scoped identity, a schema version, parameters with datatype/unit/access, optional commands, availability and a parent. Semantic labels such as `device_class` belong in adapter metadata, not core behaviour, to keep principle 6 [1][3].

### Events

An MQTT message is an observation, not automatically an event with a time and a cause. Emit a `state` observation with thing, parameter, value, `observed_at`, schema version and whether it came from a retained replay; a `discovered` or `schema` event when a config changes; an `availability` event when the will, `$state`, `bdSeq` or connection changes; and a `command` event with a correlation id.

The retained-replay distinction matters. Brokers retain last configs and often last states, and subscribers receive them immediately [1][12]. If every replay became "the light just turned on", a restart would fire automations nobody asked for [1]. A snapshot observation that updates state without triggering change-flows is safer.

Sparkplug and Homie show the lifecycle: a birth announces the schema, data carries a sequence, and a death or `lost` state makes the gap explicit [12][15]. Totem can borrow that: every adapter session gets a birth event with its schema, sequence numbers and a death event.

### Flows

Flows wire parameter events to writes or command invocations and do not see topics. Turning on a Zigbee light writes `state`; the adapter turns it into `/set` [2]. Reading a Tasmota sensor may poll and wait for `stat/.../RESULT`, but the flow just requests a read [8]. An ESPHome action uses `ExecuteServiceRequest`, not a topic [19].

That is principle 5: the adapter hides push, publish, replay and poll; the flow sees a read or write with a result and a freshness timestamp. MQTT 5 correlation data is the primitive when both ends support v5 [31]; otherwise Z2M's `transaction` or Tasmota's command/result pair [2][8].

### Where MQTT should not go

MQTT is a poor core bus: no schema, so every producer invents one; no thing, parameter or command model; retained state outlives the producer; request/response differs by convention; and the broker is a single trust domain [1][2][8][12][31]. ESPHome shows that a first-class device integration need not use MQTT [18][21]. The core stays a typed event stream; MQTT sits on either side as an input and output adapter.

## Design implications

1. **Make `mqtt` a transport adapter and keep the broker external by default.** The adapter owns connection, credentials, session, filters and retained snapshots. If Totem ships a broker, it is another adapter, not a core service, which preserves principles 1 and 8 and keeps retention behaviour out of the core [1][31].

2. **Layer convention adapters over the transport; never let the core parse MQTT payloads.** Implement `ha-mqtt-discovery`, `homie` and `sparkplug-b` separately, with `zigbee2mqtt` and `tasmota` as vendor adapters on the same transport [1][2][8][12][14].

3. **Define one thing schema wide enough for all of them, with a version.** Adapter-scoped id, schema version, parameters with datatype/unit/access, optional commands, availability, parent and origin. Z2M's `exposes` and Homie's `$description` are the best typed-property models; HA's `device_class` is a semantic hint [1][3][12]. HA's abbreviations and `migrate_discovery` flow, Homie's document version and Sparkplug's namespace all show that format changes need an explicit migration path [1][12][14].

4. **Make availability first-class with its own events.** A will message, Homie `$state`, Sparkplug `NDEATH`/`bdSeq`, Z2M `bridge/state` and an ESPHome disconnect all mean "unreachable". Do not leave the last value looking current; add an `availability` event and a `freshness` timestamp to observations [1][2][12][15][21].

5. **Distinguish retained snapshots from changes, and give sessions a lifecycle.** Tag observations with `retained` or `snapshot` and `observed_at`; let flows opt in to snapshots for state sync. Add a birth event with the adapter's schema, per-session sequence numbers and a death event, borrowing Sparkplug's model without its payload [1][12][15].

6. **Support read, write and invoke, with correlation.** A parameter write is not enough for Tasmota commands, Sparkplug metric writes or ESPHome actions. The adapter contract needs all three, each with a timeout and correlation id; use MQTT 5 correlation data where available and vendor transaction fields otherwise [2][8][19][31].

7. **Put template evaluation in the adapter, with a narrow policy.** HA configs can contain template expressions on state and command paths [1]. Start with declarative extraction (JSON path, simple arithmetic, enum and unit mapping), evaluate it inside the discovery adapter, and emit a diagnostic event for unsupported templates. Do not embed a general template engine in the core.

8. **Give discovery an owner, a TTL and a tombstone.** Record which adapter announced each thing and when; on adapter shutdown, empty payload or TTL expiry, emit a removal event and delete it. Home Assistant's ghost-entity warning shows what happens without this [1].

9. **Require MQTT 5 from any embedded broker, and test against a v3 fleet.** HA's MQTT client requires a v5-capable broker [1], while Tasmota defaults to 3.1.1 [8]. A broker adapter must serve both. Do not choose `rumqttd` without accepting that it is v3-only; `ntex-mqtt` is the v3/v5 framework to build on if embedding becomes a requirement [25][26][28].

10. **Treat ESPHome as a first-class adapter, not an MQTT device.** One persistent connection per device, entity enumeration at connect, state subscription and command RPCs; the PSK lives in the adapter's credential store. Map domain messages to parameters and commands and keep the domain name as metadata [18][19][21].

## Open questions

1. **External broker or embedded broker?** Options: require an external broker such as Mosquitto; embed a v5 broker built on `ntex-mqtt`; embed `rumqttd` and accept v3.1.1 only. Recommendation: external broker first, with `mqtt` as a client adapter and a broker adapter behind the same interface. This avoids the rumqttd v5 gap and keeps the first release small [25][26][28].

2. **How much of HA MQTT discovery should be in-box?** Options: all supported platforms; a core subset (sensor, binary_sensor, switch, light, cover, climate, number, select, text, button); or none, leaving it to a community adapter. Recommendation: the core subset, with unsupported platforms producing a diagnostic rather than a partial entity. Homie and Sparkplug can then be community adapters; neither is needed for the Home Assistant installed base [1].

3. **What is the template policy?** Options: no templates; a declarative extraction subset; a sandboxed general engine. Recommendation: the declarative subset first, scoped to the discovery adapter. A general engine is a security boundary and a compatibility treadmill, and most payloads are simple JSON extraction [1].

4. **Do things get first-class commands, or only parameters?** Tasmota needs `POWER toggle` and `Status 8`, Sparkplug writes metrics, and ESPHome exposes per-domain commands and user actions [8][14][19]. Recommendation: add a command/action facet alongside parameters. Principle 6 is about not baking device types into the core, not about pretending every device is scalar properties.

5. **Should two adapters describe the same physical device?** The same bulb can appear through Zigbee2MQTT and an HA discovery feed, and an ESPHome device can also speak MQTT [1][2][22]. Options: adapter-scoped identity with no merging; explicit user-declared aliases; automatic merge by serial or MAC. Recommendation: adapter-scoped identity plus explicit aliases, never automatic merges.

6. **Is the thing registry persisted by default?** Principle 8 says nothing is stored unless a storage adapter is installed, but a registry of current things is needed to route events. Recommendation: keep it in memory, rebuild from adapters at startup, and persist only through an optional storage adapter.

## Sources

1. Home Assistant, "MQTT" integration documentation, version 2026.11.3. https://www.home-assistant.io/integrations/mqtt/
2. Zigbee2MQTT, "MQTT Topics and Messages". https://www.zigbee2mqtt.io/guide/usage/mqtt_topics_and_messages.html
3. Zigbee2MQTT, "Exposes". https://www.zigbee2mqtt.io/guide/usage/exposes.html
4. Zigbee2MQTT, "Home Assistant" integration guide. https://www.zigbee2mqtt.io/guide/usage/integrations/home_assistant.html
5. Zigbee2MQTT, "Home Assistant integration" configuration reference. https://www.zigbee2mqtt.io/guide/configuration/homeassistant.html
6. Zigbee2MQTT source, Home Assistant extension (discovery topic construction and retained QoS 1 publish). https://raw.githubusercontent.com/Koenkk/zigbee2mqtt/master/lib/extension/homeassistant.ts
7. Zigbee2MQTT latest release metadata, version 2.14.3, 2026-11-01. https://api.github.com/repos/Koenkk/zigbee2mqtt/releases/latest
8. Tasmota, "MQTT" documentation. https://tasmota.github.io/docs/MQTT/
9. Tasmota, "Home Assistant" documentation, including the removal of MQTT discovery. https://tasmota.github.io/docs/Home-Assistant/
10. Home Assistant, "Tasmota" integration documentation. https://www.home-assistant.io/integrations/tasmota/
11. Tasmota latest release metadata, version 16.0.0, 2026-10-16. https://api.github.com/repos/arendst/Tasmota/releases/latest
12. Homie, "Homie: An MQTT Convention for IoT/M2M", version 5.0.0, released 2025-05-11. https://homieiot.github.io/specification/
13. Eclipse Sparkplug, specification page and revision history, version 3.0 dated 2022-10-21. https://sparkplug.eclipse.org/specification/
14. Eclipse Sparkplug 3.0.0, "Topics and Messages" chapter. https://raw.githubusercontent.com/eclipse-sparkplug/sparkplug/master/specification/src/main/asciidoc/chapters/Sparkplug_4_Topics.adoc
15. Eclipse Sparkplug 3.0.0, "Operational Behavior" chapter. https://raw.githubusercontent.com/eclipse-sparkplug/sparkplug/master/specification/src/main/asciidoc/chapters/Sparkplug_5_Operational_Behavior.adoc
16. Eclipse Sparkplug 3.0.0, "Payloads" chapter. https://raw.githubusercontent.com/eclipse-sparkplug/sparkplug/master/specification/src/main/asciidoc/chapters/Sparkplug_6_Payloads.adoc
17. Eclipse Sparkplug repository README, noting that 4.0.0 is developed on the `develop` branch. https://github.com/eclipse-sparkplug/sparkplug
18. ESPHome, "Native API Component", documentation for 2026.11.1. https://esphome.io/components/api.html
19. ESPHome, `api.proto` protocol definition (framing, RPCs and message types). https://raw.githubusercontent.com/esphome/esphome/dev/esphome/components/api/api.proto
20. aioesphomeapi, Noise protocol and PSK handling. https://raw.githubusercontent.com/esphome/aioesphomeapi/main/aioesphomeapi/_frame_helper/noise_encryption.py
21. Home Assistant, "ESPHome" integration documentation. https://www.home-assistant.io/integrations/esphome/
22. ESPHome, "MQTT Client Component" documentation. https://esphome.io/components/mqtt.html
23. ESPHome latest release metadata, version 2026.11.1, 2026-11-25. https://api.github.com/repos/esphome/esphome/releases/latest
24. crates.io, `rumqttc` 0.25.1, published 2025-11-21. https://crates.io/crates/rumqttc
25. crates.io, `rumqttd` 0.20.0, published 2025-09-29. https://crates.io/crates/rumqttd
26. Bytebeam, rumqtt repository README (feature matrix, including the unchecked MQTT 5 item for rumqttd). https://github.com/bytebeamio/rumqtt
27. crates.io, `ntex-mqtt` 10.0.2, published 2026-11-16. https://crates.io/crates/ntex-mqtt
28. ntex-mqtt repository README (v3.1.1 and v5, QoS 0/1/2, TLS, WebSocket, topic routing). https://github.com/ntex-rs/ntex-mqtt
29. crates.io, `paho-mqtt` 0.14.0, published 2026-03-26. https://crates.io/crates/paho-mqtt
30. crates.io, `minimq` 0.13.6, published 2026-11-20. https://crates.io/crates/minimq
31. OASIS, "MQTT Version 5.0", OASIS Standard, 2019-03-07. https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html
