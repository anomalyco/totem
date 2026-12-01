# Standards for describing things generically

## Summary

- The nine standards answer two different questions. WoT TD, OCF, Matter and ZCL describe how a thing is read and driven; SAREF, Brick, schema.org and Haystack describe what a thing is, what it measures and how it relates to other things; Home Assistant's registries record which things exist and how they are grouped.
- W3C WoT TD 1.1 is the closest prior art for Totem's thing model: properties, actions and events, each with typed payload schemas, plus Thing Models that let one description extend or import another [1].
- TD's `forms`, `securityDefinitions` and `@context` should not go into Totem's thing documents. They carry transport, credentials and JSON-LD semantics into the description; principle 8 keeps connections and credentials in adapters, and principle 9 keeps the API single and generated [1].
- OCF and Matter/ZCL show both sides of fixed device taxonomies: certification and out-of-the-box interop, at the cost of a specification release per category. Matter 1.6 (June 2026) deliberately added no new device categories [8][10].
- Brick, Haystack and SAREF supply what a generic thing schema needs — point kinds, a unit vocabulary and relationship names — but their class hierarchies and inference belong in adapters, not in the core [18][21][22][28].

## How it works

WoT TD, OCF, Matter and ZCL are interaction models: they define what a thing exposes and how a client operates it. SAREF, Brick, schema.org and Haystack are semantic models: they define classes, properties, units and relationships, and leave the transport to someone else. Home Assistant's registries are neither; they are the bookkeeping layer that makes the other models usable over time.

### W3C Web of Things Thing Description

TD 1.1 is a W3C Recommendation dated 5 December 2023 [1]. It defines an information model and a default JSON serialisation for a Thing Description (TD): metadata and interfaces for a physical or virtual entity. A TD can be hosted by the thing or externally, and is JSON that may also be processed as JSON-LD [1]. WoT's architecture separates direct communication from indirect communication through an Intermediary that relays or transforms messages between a Consumer and a Thing [2].

The interaction model has three affordances:

- **Property** exposes state. It can be read, written, or both, and can be marked observable so the thing pushes new values [1].
- **Action** invokes a function. It has optional `input` and `output` data schemas and three hints: `safe`, `idempotent` and `synchronous` [1].
- **Event** describes an asynchronous source, with optional `subscription`, `data`, `dataResponse` and `cancellation` schemas [1].

A property is also a data schema, so it carries `unit`, `readOnly`/`writeOnly`, `enum`, `oneOf`, `default`, numeric bounds and array `items` directly; actions and events carry their payload schemas in `input`/`output` and `data`. The vocabulary is a JSON Schema subset [1].

A TD attaches `forms` to each interaction. A form has a mandatory `href` and optional `op`, `contentType`, `contentCoding`, `subprotocol`, `security`, `scopes`, `response` and `additionalResponses`. `op` is a closed vocabulary: `readproperty`, `writeproperty`, `observeproperty`, `unobserveproperty`, `invokeaction`, `queryaction`, `cancelaction`, `subscribeevent`, `unsubscribeevent`, and bulk operations such as `readallproperties` [1]. This is the protocol-binding layer: the description tells a client exactly how to make the request, including which subprotocol an event uses (`longpoll`, `websub`, `sse`).

Security sits in the same document. `securityDefinitions` covers no-security, auto, basic, digest, API key, bearer, PSK, OAuth2 and combinations, and a form names the scheme it needs [1].

Reuse is handled by Thing Models. A model is marked `tm:ThingModel`, may extend another model with a `tm:extends` link, import a fragment by reference with `tm:ref` (a URI plus a JSON Pointer), mark terms optional with `tm:optional`, and leave placeholders for a concrete TD. The `version` object recommends semantic versioning [1].

Semantics are an extension layer, not part of the core vocabulary. `@context` can add vocabularies, and the specification's own examples annotate a TD with SAREF types and give a temperature unit as an OM URI [1].

The Binding Templates note that used to hold the protocol vocabulary was retired on 4 November 2025; bindings now live in the TD's bindings section and the WoT Binding Registry [3]. Profiles, which constrain a TD to a named interoperable subset, were still a Working Draft on 4 November 2025 [4].

### Open Connectivity Foundation (OCF)

OCF 2.2.8 is dated 4 June 2025 [5]. Its core is resource-oriented REST: a Resource is an entity with a URI and typed Properties, and interaction is CRUDN (Create, Retrieve, Update, Delete, Notify), plus discovery, monitoring and maintenance [5][6].

Every Resource has common properties: mandatory `rt` (an array of Resource Type IDs) and `if` (OCF Interfaces), optional `n` (human-readable name) and `id` (unique across the server) [6]. A Property has a name, a value, a value type, value rules (range, enumeration, pattern, conditional), access modes `r` and `w`, and a mandatory flag [6].

Resource Types are defined in OpenAPI 2.0 with JSON Schema, and their IDs are dotted names; the `oic` prefix is reserved for OCF [6]. A Device Type is a named minimum set of Resource Types, described as a hint about what the device is during discovery [6]. All devices must support `/oic/res`, `/oic/p` and `/oic/d` [6].

The Temperature resource is a compact example of OCF's parameter style: a `temperature` property, a `units` property restricted to `C`, `F` or `K` with Celsius as the default, and a `range` that defaults to plus or minus MAXINT. Its CRUDN operations are Create, Read, Update, Delete and Notify, mapped to `get`, `post` and `observe` [7].

OCF also standardises bridging. The Bridging specification covers translation between OCF and non-OCF ecosystems, and there are mapping specifications for Matter clusters, Zigbee clusters, Z-Wave, LwM2M, oneM2M, AllJoyn and others [5].

### Matter device types

Matter is published as four documents: Core, Application Cluster (the data model for each cluster, with attributes, commands and events), Device Library (device types and the clusters each requires), and Namespace [8]. The current release is 1.6.0 (June 2026). 1.5 (November 2025) added cameras, closures, soil sensors and energy tariffs; 1.5.1 (March 2026) added multi-stream video; 1.6 concentrates on commissioning, multi-ecosystem coordination and context-driven control rather than new device categories [8][9][10].

The data model is endpoint-based. A node has endpoints, each endpoint carries clusters, and the Descriptor cluster lists the endpoint's `DeviceTypeList`, `ServerList`, `ClientList` and `PartsList` [13]. Device types are named sets of required clusters defined in the Device Library [8]. Matter 1.5 added camera, closure and soil-sensor device types [9]. The definitions are machine-readable: one XML file describes each type's clusters, composite types declare endpoint composition, and the Bridged Node type (device id `0x0013`, revision 3) requires the Bridged Device Basic Information cluster [11].

Each cluster has a numeric ID, attributes with typed values and constraints, commands with arguments, and events with fields. In On/Off (cluster `0x0006`), `OnOff` is a boolean attribute, and Off, On and Toggle are client-sourced commands; On and Toggle are mandatory only when the `OFFONLY` feature is absent [12]. Door Lock events such as `DoorLockAlarm` are marked `priority="critical"` [35]. Conformance is declared per element (mandatory, optional, conditional on a feature or revision), and each cluster carries a revision [12][13].

Matter's bridging model matters for Totem: the Bridged Node type exists to host endpoints bridged from a non-Matter technology, and each bridged endpoint carries Bridged Device Basic Information for vendor, product and user-assigned name [11][14].

### Zigbee Cluster Library (ZCL)

ZCL revision 8 (document 07-5123, December 2019) is organised as 15 chapters: introduction, foundation, then domain chapters for general clusters, measurement and sensing, lighting, HVAC, closures, security and safety, protocol interfaces, smart energy, OTA upgrades, telecom, commissioning, retail and appliances [15].

A cluster is "a specification defining one or more attributes, commands, behaviors and dependencies" and, in practice, an instance on an endpoint [15]. Most clusters use a client/server model: the server stores the attributes, and the client reads or manipulates them. Type 1 clusters are driven client-to-server (On/Off); type 2 clusters report server-to-client (Temperature Measurement) [15].

An attribute has an identifier, a data type and an access type: `R`, `W`, `RW`, `R*W`, `P` (reportable) or `S` (scene) [15]. Every cluster instance has a mandatory `ClusterRevision` global attribute from ZCL6 onwards [15].

Interaction goes through foundation commands rather than bespoke verbs: read attributes, write attributes, configure reporting, read reporting configuration, report attributes, discover attributes [15]. Reporting is configured per attribute with a minimum interval, a maximum interval and a reportable change; the reportable change is omitted for discrete types [15]. Measurement clusters share a `MeasuredValue`, `MinMeasuredValue`, `MaxMeasuredValue` and `Tolerance` pattern [15].

Above the specification, Zigbee2MQTT's `exposes` model is a useful practical abstraction. It reduces everything to generic `binary`, `numeric`, `enum`, `text`, `composite` and `list` types plus a few specific ones (light, switch, fan, cover, lock, climate). Each expose carries a three-bit `access` mask (published, settable, gettable), a `category` (config, diagnostic or regular), units, bounds, step and named presets [16].

### SAREF

SAREF is ETSI's reference ontology for smart applications, published as a core plus vertical extensions for energy, building, city, water, wearables and others [17]. The portal documents the core as ETSI TS 103 264 V4.1.1, and the framework is also published as European Norm EN 303 760 (2024-10) [17][18].

Its main distinction is generic versus specific. A taxonomy holds `DeviceKind` and `FeatureKind`; an application holds `Device` and `FeatureOfInterest`. Properties follow the same split (`Property` versus `PropertyOfInterest`), with `PropertyValue` for the value [18].

Around that core it defines states, functions, commands, services, observations and actuations, plus commodities and tasks. A device links to the tasks it is designed for with `accomplishes`, and can consume, produce or store commodities [18]. The point of a reference ontology is that each external vocabulary needs one mapping to it, rather than one mapping per pair of vocabularies [18].

### Brick

Brick is a Semantic Web schema for buildings: an extensible dictionary of classes, a set of relationships, and an RDF data model [19]. The current release is 1.5.0 (29 October 2026) [20].

Entities are physical (equipment, devices, spaces), virtual (sensing points, actuation points, computed points) or logical (zones, systems) [21]. Brick splits relationships into composition, topology, telemetry and control [21]. Telemetry is modelled with `Point` subclasses: Sensor, Setpoint, Alarm, Command, Parameter and Status [22]. Points attach to equipment with `hasPoint`/`isPointOf`, and units attach with `brick:hasUnit` pointing at a QUDT unit such as `unit:DEG_F` [22].

Since 1.4.0 the Brick download also contains the RealEstateCore ontology [20].

### schema.org

schema.org's current release is 30.1 (16 September 2026) [23]. `Thing` is the root type, with `name`, `description`, `identifier`, `url`, `sameAs`, `alternateName` and `potentialAction` [24].

`Action` models an act by an agent on an object, with `instrument`, `result`, `startTime`, `endTime`, `actionStatus` and `error` [25]. `PropertyValue` models a named value with `propertyID`, `value`, `minValue`, `maxValue`, and a unit as a UN/CEFACT three-character code or URL in `unitCode`, or text in `unitText` [26].

In the terms read here, `Action` has no field for an endpoint or protocol: schema.org publishes facts about things, it does not drive them [24][25][26].

### Project Haystack

Haystack 4.0.0 was released on 7 July 2025 [30]. Its data model is dicts of tags, with first-class types for refs, dates, times, coordinates and numbers-with-units; data moves as dicts, lists and grids [29].

A Number carries an optional unit, and that unit must be a symbol in the standard unit database [29]. Entities are identified by `Ref`. Definitions ("defs") are themselves dicts with a `def` tag, a `doc`, and an `is` tag that places them in a subtype taxonomy; associations model relationships such as a boiler producing steam [28]. There are three def types: tag, conjunct (a named set of tags) and key (a feature-specific name) [28].

The documentation describes the layers as vocabulary, taxonomy and ontology, and notes that the data model works without any defs at all [28]. Its index names the nouns a building model needs: site, space, system, equipment, device, point and protocol [27].

### Home Assistant registries

HA's entity registry finds an entity by three things together: its domain, the integration that provides it, and a unique ID that only has to be unique within that pair. The unique ID must never change, or the user's settings are lost. The registry stores the entity ID and everything the user changed: name, icon, area, enabled state and options such as a preferred unit [31].

The device registry groups entities into devices. A device has `identifiers` (domain, id) and/or `connections` (MAC, Bluetooth, UPnP, Zigbee), `manufacturer`, `model`, `model_id`, `serial_number`, `sw_version`, `hw_version`, `area_id`, `labels`, `entry_type`, `via_device_id` for the device it is reached through, and `parent_device_id` for child devices [32].

Entities link to a device through `device_info`/`DeviceInfo`, which carries the same identity fields plus `suggested_area` and `via_device_id`; a hub without entities can be registered directly [32].

The entity layer adds semantics per platform. A sensor has `native_value`, `device_class`, `state_class` and `native_unit_of_measurement`, and HA converts the native unit to the user's preferred unit [34]. Entities can carry an entity category, where `config` and `diagnostic` mark settings and diagnostics rather than main features; a sensor cannot be `config` [31][33][34].

### Side by side

A dash means the documents read here do not cover that column.

| Standard | Unit of description | State | Command | Notification | Transport in the model? | Extends by |
| --- | --- | --- | --- | --- | --- | --- |
| WoT TD | Thing | Property | Action | Event | Yes, `forms` | Thing Models, `@context` |
| OCF | Resource | Property | CRUDN Create/Update | Observe/Notify | Yes, resource URIs | Resource Types, vendor types |
| Matter | Endpoint with device type | Attribute | Cluster command | Cluster event | No, the interaction model is in the protocol | Device types, features, revisions |
| ZCL | Cluster instance | Attribute | Cluster command | Report Attributes | No, frame formats | Manufacturer-specific clusters and attributes |
| SAREF | Device / Feature of Interest | Property, State | Command, Function | Observation, Actuation | — | Ontology extensions |
| Brick | Entity / Point | Point value | Command point | — | No | Classes, RealEstateCore alignment |
| schema.org | Thing | PropertyValue | Action | Event type | No | `additionalType`, `sameAs` |
| Haystack | Entity (dict of tags) | Tag, Number with unit | — | — | No, data model only | Defs, associations |
| HA | Entity and device | State and attributes | Domain methods | — | No | Integrations, entity descriptions |

## What it means for Totem

**Things.** TD's three affordances match Totem's parameter/action/event vocabulary almost exactly, with one important difference: TD gives properties a full data schema, gives actions and events payload schemas, and then adds a form to say how to reach each one. Totem's Schema primitive already gives the typed payloads. A thing document should add the rest: identity, path, the schemas it speaks, and three maps of named properties, actions and events. That is TD minus `forms`.

**Adapters.** TD Thing Models are the best existing model for adapters stacking. A model can extend another, import a definition by reference (`tm:ref`), mark parts optional and leave placeholders [1]. A Philips adapter owning a bridge owning lights is exactly that composition. Matter's Bridged Node type and Bridged Device Basic Information cluster show the same shape on the wire: the bridge hosts a child endpoint and declares that it is bridged from another technology [11][14]. OCF goes further and standardises the bridge itself, with mapping specifications for Matter, Zigbee and Z-Wave clusters [5]. Totem should copy the shape, not the machinery: the parent adapter owns the child's schemas, and the child references them.

**Flows.** A flow binds schema outputs to schema inputs. It must never see `href`, `contentType` or `op`. TD needs forms because a TD is consumed directly by a remote client; in Totem the adapter is the only client of its protocol, and every other client goes through the generated API. Keeping binding data in the adapter manifest is also what makes principle 5 work: a polled bank feed and a pushed bulb produce the same description and the same events.

**Events.** Matter events can carry a priority (Door Lock uses `critical`), and ZCL configures reporting per attribute with intervals and a reportable change [15][35]. Both are useful hints for an agent or a UI, and neither should become a bus semantic. The bus already has delivery classes, retained schemas and grant rate limits; the thing document can expose `observable`, a suggested minimum interval and a deadband so clients know what to expect without the adapter leaking how it gets the data.

**Aggregation and semantics.** Brick's four relationship families (composition, topology, telemetry, control) and Haystack's `is` taxonomy plus associations are a checklist for what a generic model eventually needs [21][28]. SAREF's `Property` versus `PropertyOfInterest` split is the right level of indirection for a parameter that belongs to a thing instance rather than to a class [18]. None of this should enter the core: OWL inference, global IRIs and subtype taxonomies are a different model from a path tree and an event bus, and principle 6 keeps the core at the level of things, not classes.

## Design implications

1. **Define a thing document and keep transport out of it.** Fields: `id`, `path`, `adapter`, `title`, `description` (both localisable), `version`, `schemas`, `properties`, `actions`, `events`, `relations`, `profiles`, `aliases`. No `forms`, `href`, `base` or `securityDefinitions`. The adapter manifest holds the binding and the credentials reference.

2. **Give every parameter one envelope.** `{schema, value, unit, time, quality, source}`, with `schema` naming the payload shape and `value` carrying the typed data. This borrows Haystack's number-with-unit and OCF's explicit `units` property, and gives flows a single shape to match on [7][29].

3. **Borrow the TD DataSchema subset, not JSON-LD.** Support `type`, `enum`, `minimum`/`maximum`, `unit`, `readOnly`/`writeOnly`, `oneOf`, array `items` and `default`, and add Totem's `retained` and `ephemeral` flags [1]. Do not put `@context` in the core schema format; if a consumer needs RDF, a projection adapter adds it.

4. **Keep the three affordances distinct.** A property is state, an action is an invocation with input and output, an event is a notification with a data schema [1]. Do not model a write as an action or let a property carry a command payload; ZCL's access modes show how quickly that distinction blurs when it is optional [15].

5. **Copy TD's action hints and add Totem's request fields.** `safe`, `idempotent` and `synchronous` are cheap, well understood and useful to an agent deciding whether it may retry [1]. Pair them with the existing `correlation_id` and `deadline_ms` from the request primitive.

6. **Reuse schemas by reference, not by copying.** TD's `tm:extends` and `tm:ref` are the right precedent for stacked adapters [1]. A child adapter should reference the parent's parameter definitions by id and version, so a fix in the parent reaches every child without a migration.

7. **Treat profiles as data, never as core types.** A profile is a named bundle of required schemas with conformance rules: mandatory, optional, conditional. Matter device types, ZCL clusters and Brick classes are all named bundles of this kind [8][12][19]. Shipping them as a data adapter means a new Matter release does not require a Totem release.

8. **Tag point kinds in the schema, not in a class tree.** Brick's Sensor, Setpoint, Alarm, Command, Parameter and Status are a good closed list for what a parameter means [22]. Put the kind in schema metadata so a UI or agent can filter without knowing the device.

9. **Pick one unit vocabulary and store both forms.** A canonical value in SI, the original value and unit, and a unit code on the wire. UCUM codes for the wire, with an optional QUDT or OM IRI as the semantic reference that Brick and SAREF can consume [18][22][26]. Conversion belongs in a unit adapter, not in every device adapter.

10. **Define a small closed relationship schema.** Composition (`composed_of`, `part_of`), place (`located_in`), telemetry (`measures`, `controls`) and topology (`feeds`, `via`) cover Brick's four families without importing OWL [21]. Make it a `relations@1` schema carried by things, not an edge type in the core.

11. **Keep identity in two layers.** The ULID is the identity; the adapter's natural key (serial, MAC, bridge id) is how the same thing is found again. Never key on a name, IP address or hostname; Home Assistant's registry docs list those among the values that change [31][32].

12. **Keep foreign identifiers as aliases.** Matter cluster `0x0006`, a ZCL cluster id, OCF's `oic.r.temperature` and a SAREF IRI are all useful for interop and all bad primary keys [7][12][18]. Store them in `aliases`, and let a bridge adapter translate in both directions.

13. **Project outward, do not model outward.** A schema.org projection adapter can turn a thing into `Thing`/`Action`/`PropertyValue` for web clients and LLM tools, and an OCF or Matter adapter can present native resources and clusters [8][24][25][26]. Neither shape should appear in the core.

## Open questions

1. **Are thing descriptions events or documents?** Totem's core is an event stream, but a description is a document that changes rarely. Options: (a) `thing.described@1` events, retained by the bus and re-emitted on change; (b) a `describe` request answered by the owning adapter; (c) both. Recommendation: (a) for subscribers and (b) for on-demand detail, with the adapter authoritative.

2. **Does the core need a profile registry?** Options: a core table of Matter device types, ZCL clusters and Brick classes; or a data adapter that ships them. Recommendation: the adapter. It keeps principle 6 intact and lets the profile set version independently of the binary.

3. **Which unit vocabulary is canonical?** The candidates are UCUM, QUDT, OM and Haystack's unit database; QUDT is what Brick uses and OM is what the WoT TD examples use [1][22][29]. Recommendation: UCUM as the wire code, an optional QUDT or OM IRI as the semantic reference, and a conversion adapter. Benchmark it against real Zigbee, Matter and bank-feed payloads before fixing it.

4. **Do relationships live in the core or in a schema?** The primitives draft says one tree, while Brick and Haystack are graphs [21][28]. Recommendation: the tree owns mounting and grants; relationships are schema data on things. That keeps the core small and still lets a dashboard ask "what feeds this zone".

5. **Should a thing document expose native protocol metadata?** An opaque `native` block (cluster id, endpoint, ZCL attribute, OCF resource path) would help debugging and agent reasoning, but it can leak credentials or internal addresses. Recommendation: allow it only as redacted, adapter-supplied data that the core never interprets.

6. **Is a device a thing?** HA keeps devices and entities separate; Matter and OCF have device types [6][8][32]. Totem has only things. Recommendation: no core device type. A thing that groups things is a relation (`composed_of`), and a thing that is an adapter is an adapter. This is the decision most likely to be revisited, because it changes the path tree, the UI and the grant model.

7. **Should the API accept JSON-LD or `@context` at all?** Recommendation: no in the core. Semantic annotation is an adapter's projection, as TD itself treats it as an extension layer [1].

8. **How do schema names carry version and vendor?** The primitives draft already puts the major version in the name (`brightness@1`). The open part is vendor extension: a namespaced name such as `vendor.example/soil-moisture@1` versus a registry of short names. Recommendation: namespace, with a short alias for the common ones, so third-party adapters never collide.

## Sources

1. https://www.w3.org/TR/wot-thing-description11/
2. https://www.w3.org/TR/wot-architecture11/
3. https://www.w3.org/TR/wot-binding-templates/
4. https://www.w3.org/TR/wot-profile/
5. https://openconnectivity.org/developer/specifications/
6. https://openconnectivity.org/specs/OCF_Core_Specification_v2.2.5.pdf
7. https://openconnectivity.org/specs/OCF_Resource_Type_Specification.pdf
8. https://handbook.buildwithmatter.com/specification/
9. https://csa-iot.org/newsroom/matter-1-5-introduces-cameras-closures-and-enhanced-energy-management-capabilities/
10. https://csa-iot.org/newsroom/matter-1-6-enables-more-intuitive-setup-multi-ecosystem-experiences-and-context-driven-control/
11. https://raw.githubusercontent.com/project-chip/connectedhomeip/master/src/app/zap-templates/zcl/data-model/chip/matter-devices.xml
12. https://raw.githubusercontent.com/project-chip/connectedhomeip/master/src/app/zap-templates/zcl/data-model/chip/onoff-cluster.xml
13. https://raw.githubusercontent.com/project-chip/connectedhomeip/master/src/app/zap-templates/zcl/data-model/chip/descriptor-cluster.xml
14. https://raw.githubusercontent.com/project-chip/connectedhomeip/master/src/app/zap-templates/zcl/data-model/chip/bridged-device-basic-information-cluster.xml
15. https://wiki.homed.dev/assets/pdf/ZigBee_Cluster_Library_Specification.pdf
16. https://www.zigbee2mqtt.io/guide/usage/exposes.html
17. https://saref.etsi.org/
18. https://saref.etsi.org/core/
19. https://brickschema.org/
20. https://brickschema.org/resources/
21. https://docs.brickschema.org/brick/relationships
22. https://docs.brickschema.org/brick/timeseries
23. https://schema.org/docs/releases.html
24. https://schema.org/Thing
25. https://schema.org/Action
26. https://schema.org/PropertyValue
27. https://project-haystack.org/doc/
28. https://project-haystack.org/doc/docHaystack/Defs
29. https://project-haystack.org/doc/docHaystack/Kinds
30. https://github.com/Project-Haystack/haystack-defs/releases/tag/v4.0.0
31. https://developers.home-assistant.io/docs/entity_registry_index/
32. https://developers.home-assistant.io/docs/device_registry_index/
33. https://developers.home-assistant.io/docs/core/entity/
34. https://developers.home-assistant.io/docs/core/entity/sensor/
35. https://raw.githubusercontent.com/project-chip/connectedhomeip/master/src/app/zap-templates/zcl/data-model/chip/door-lock-cluster.xml
