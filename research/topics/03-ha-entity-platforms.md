# Home Assistant entity platforms

## Summary

- Home Assistant models everything it can read or control as an *entity* in a domain; the contributor docs document 44 entity platforms, each fixing a scalar state, static attributes, an optional-feature bitmask and a fixed action list [1].
- The state is a string of at most 255 characters, attributes are a JSON dictionary the recorder drops above 16 KiB, and `unavailable` (cannot reach) is distinct from `unknown` (no value) [3][5].
- Semantics a generic model would keep as data are closed enums in Core: 62 sensor and 29 binary-sensor device classes, 9 light colour modes, 22 `media_player` feature flags [46][20][37][39].
- Event-shaped things (`event`, `button`, `scene`, `notify`, voice and AI entities) store the last occurrence as their state, because entity state is their only durable slot [30][21][53].
- Home Assistant is adding composition and flow primitives (hub and child devices, IR/RF brokers, per-integration triggers) while closing Core to new integrations, the pressure Totem's adapter model removes [4][35][13][14].

## How it works

This covers the 44 platform pages in the contributor docs' entity index [1]; domains without a platform page are out of scope. Facts are checked against Home Assistant 2026.11.3, released 2026-11-23 [15].

### The entity and the state machine

An entity is the smallest object in Home Assistant that has a state. Entities belong to domains such as `sensor`, `light` or `climate`; each domain is a base class integrations subclass, and that shared shape is what makes a light from one brand behave like another in dashboards, automations and voice assistants [1]. An integration creates entities in a platform module and adds them with `async_add_entities` [1].

The state machine keeps one immutable `State` per entity: `entity_id`, a string state, a JSON attribute dictionary, `last_changed`, `last_updated`, `last_reported` and a `Context` [5]. The state is a string of at most 255 characters; longer values are logged and replaced with `unknown`, and numbers are stringified [3]. `available = False` yields `unavailable`; `None` yields `unknown` [3].

Attributes are layered: capability attributes (mirrored into the registry), domain state attributes, the integration's `extra_state_attributes`, then generics such as `unit_of_measurement`, `device_class` and `supported_features` [3]. A supported attribute is always present and `None` when it has no value, so "unsupported" and "no reading" stay distinct. The recorder drops all attributes above 16 KiB, which is why changing values are pushed into their own entities [3].

### Identity, devices, areas

Entity IDs are `domain.object_id`, and users can rename them. The registry finds an entity by (domain, integration, unique ID), and the unique ID must never change [4]. Entities with a unique ID link to a device through `device_info`; devices are matched by identifiers or connections and carry manufacturer, model, serial, firmware, `suggested_area` and `via_device_id` for a device reached through a hub. `ChildDeviceInfo` registers a logical part such as a power-strip outlet [4].

Areas are user-owned, sit on floors, and carry aliases, labels and optional temperature and humidity entities; an integration may only suggest one [9]. Labels also participate in action targeting [7].

The registry holds UX policy too: `entity_category` (`config` or `diagnostic`) keeps an entity out of dashboards, voice exposure and area actions by default, `entity_registry_enabled_default` registers noise as disabled, and per-entity options store display precision or a default lock code [4]. One config entry may have at most 10,000 enabled entities, except Z-Wave and Matter [4].

### The platform contract

A platform fixes how properties become a state, which optional features exist, and which actions the entity answers [2]. `supported_features` is a domain bitmask; HA strips arguments for unset features and rejects actions whose feature is missing [37][26][31]. Capabilities may change at runtime, but each change updates the registry and resyncs consumers such as voice assistants; HA warns above 100 changes per hour [2].

Actions are the domain's methods, described in `services.yaml` and registered with a schema. Entity actions resolve a target naming entities, devices, areas, floors or labels, honour an `exclude` block, and can be filtered by required features [7][10]. Actions may return data, and errors are exceptions rather than error codes [7][10]. Integrations can register their own triggers and conditions with the same target-and-options shape, but the API is young and most implementations are still the entity domains [13].

### Push and poll

`should_poll` is true by default; push integrations set it false [2]. A `DataUpdateCoordinator` polls once for many entities, backs off on failure and marks them unavailable [11]. The manifest records an IoT class (`local_polling`, `local_push`, `cloud_polling`, `cloud_push`, `assumed_state`, `calculated`), which states whether the integration polls or is pushed to [12].

### Device classes and closed vocabularies

Device classes are enums per domain, and they are semantic: a sensor's class selects allowed units and conversion, permitted state classes, icon, default name and statistics behaviour [46]; a switch's or cover's class selects voice-assistant type and wording [49][26]. Adding one changes Core's entity model, and proposals are considered only when common across brands [2]. The same closure applies to colour modes, feature flags and state vocabularies: a light must report a supported colour mode while it is on, a vacuum has 14 flags, 11 current (one informational) and three deprecated, and a media player has 22 [37][55][39].

### The catalogue

The Totem column lists parameters (`p`) and actions (`a`) where they exist; every parameter change emits an event.

**Measurement and status**

| Domain | State and key attributes | Features and actions | Device classes | Totem shape |
| --- | --- | --- | --- | --- |
| `sensor` [46] | Native value converted to the user's unit, as a string; unit, `device_class`, `state_class`, `options`. | None; a state class opts into long-term statistics (min/mean/max or a running sum). | 62: 58 numeric with unit tables plus `date`, `enum`, `timestamp`, `uptime`. | p: value, unit, aggregation; a: none |
| `binary_sensor` [20] | `on` / `off` / `unknown`; `device_class`. | None. | 29; the class decides what on and off mean. | p: bool plus vocabulary; a: none |
| `event` [30] | Last event time in ISO 8601 with milliseconds; `event_type` plus attributes. | None; fired from code, and same-millisecond events are spaced 1 ms apart. | `button`, `doorbell`, `motion`, with standard event types. | event only, no state |
| `weather` [59] | `condition` (15 values) plus temperature, humidity, pressure, wind, visibility, UV, ozone. | Daily, hourly and twice-daily forecasts; `weather.get_forecasts`. | None. | p: readings; a: forecast(range) |
| `device_tracker` [29] | `home`, `not_home`, a zone name or `unknown`; lat, lon, accuracy, `in_zones`, `source_type`. | None; GPS, router and connection-only base classes. | None; `gps`, `router`, `bluetooth`, `bluetooth_le`. | p: position, zone; a: none |
| `geo_location` [32] | Distance from home; `source`, lat, lon. | None. | None. | ephemeral thing; lifetime owned by the adapter |
| `calendar` [22] | `on` while an event runs, else `off`; message, start, end, location. | Create, update, delete; `calendar.get_events`; RFC 5545 shapes. | None. | p: events; a: list, create, update, delete |
| `image` [34] | `image_last_updated`; image from a URL or bytes. | `image.snapshot`. | None. | p: asset reference; a: snapshot |
| `camera` [23] | `recording`, `streaming` or `idle`; brand, model, motion. | On/off and stream; stills, HLS or WebRTC; snapshot, record, play stream; two-way audio. | None. | p: state, stream reference; a: snapshot |
| `todo` [52] | Count of open items; items with `uid`, `summary`, `status`, `due`. | 7 features; add, get, update, remove, remove completed [60]. | None. | p: items; a: item actions |
| `air_quality` [17] | Deprecated; PM2.5 as state, other readings as attributes. | None; docs say use one sensor per reading. | None. | bundle of parameters; the deprecation argues for composition |

**Control**

| Domain | State and key attributes | Features and actions | Device classes | Totem shape |
| --- | --- | --- | --- | --- |
| `light` [37] | `on` / `off`; brightness 1–255, colour mode and temperature, HS/XY/RGB/RGBW/RGBWW, effect. | 3 features (effect, flash, transition); turn on, off, toggle; colour is converted to a supported mode. | None; 9 usable colour modes. | p: power, brightness, colour, effect; a: set |
| `switch` [49] | `on` / `off` / `unknown`. | No features; turn on, off, toggle. | `outlet`, `switch`. | p: power; a: set, toggle |
| `climate` [24] | `hvac_mode` (7 values); current and target temperature, range, humidity, presets, fan and swing modes, `hvac_action`. | 9 features; set mode, temperature, humidity, fan, preset, swing. | None; 8 HVAC actions. | p: mode, temperatures, fan, preset, swing, activity; a: set |
| `cover` [26] | `opening`, `closing`, `closed`, `open`; position 0–100, tilt, speed. | 9 features; open, close, stop, set position, four tilt features, speed. | 10, from `awning` to `window`. | p: position, tilt, motion; a: open, close, stop, set |
| `lock` [38] | `jammed`, `opening`, `locking`, `open`, `unlocking`, `locked`, `unlocked`; `code_format`. | 1 feature (latch); lock, unlock, open; code checked before dispatch. | None. | p: locked, jammed, latch; a: lock, unlock, open(code) |
| `valve` [56] | `opening`, `closing`, `closed`, `open`; position when `reports_position`. | 4 features; open, close, stop, set position. | `water`, `gas`. | p: position or open/closed; a: same as cover |
| `fan` [31] | `on` / `off`; percentage 0–100, preset, direction, oscillating. | 6 features; set speed, preset, direction, oscillate, on/off. | None. | p: power, speed, preset, direction; a: set |
| `humidifier` [33] | `on` / `off`; target humidity, mode, `action`. | 1 feature (modes); set humidity, mode, on/off. | `humidifier`, `dehumidifier`. | p: power, target humidity, mode, activity; a: set |
| `water_heater` [58] | `current_operation`; current and target temperature, range, away. | 4 features; set temperature, mode, away, on/off. | None; six named modes plus off. | climate shape, smaller |
| `media_player` [39] | `off`, `on`, `idle`, `playing`, `paused`, `buffering`; ~40 attributes. | 22 features; transport, seek, volume, mute, source, play media, browse, search, shuffle, repeat, group. | `tv`, `speaker`, `receiver`, `projector`. | p: power, playback, volume, source, now playing; a: many small actions |
| `vacuum` [55] | `cleaning`, `docked`, `idle`, `paused`, `returning`, `error`; fan speed, segments. | 11 features; start, pause, stop, dock, locate, spot clean, clean segments, send command. | None. | p: activity, fan speed; a: start, pause, dock, clean(segments) |
| `lawn_mower` [36] | `mowing`, `paused`, `returning`, `docked`, `idle`, `error`. | 4 features; start, pause, stop, dock. | None. | p: activity; a: four verbs |
| `siren` [47] | `on` / `off`; tones. | 5 features; on with tone, volume, duration; off. | None. | p: sounding, tone; a: sound, silence |
| `alarm_control_panel` [16] | 10 states from `disarmed` to `triggered`, including `arming`, `pending`, `armed_custom_bypass`; `changed_by`. | 6 features; disarm, one action per arm mode, trigger; optional code. | None. | p: state; a: arm(mode, code), disarm(code) |
| `remote` [43] | `on` / `off`; current activity. | 3 features; send, learn, delete command. | None. | p: power, activity; a: send(command) |
| `number` [41] | Numeric value in the user's unit; min, max, step, mode. | None; `number.set_value`. | Sensor classes minus the four non-numeric ones. | p: bounded number; a: set |
| `select` [45] | `current_option`; `options`. | None; set option, plus first/last/next/previous in the base class. | None. | p: enum plus vocabulary; a: set |
| `text` [50] | String up to 255 characters; min, max, pattern, mode. | None; `text.set_value`. | None. | p: bounded string; a: set |
| `date` [27] | ISO date. | None; `date.set_value`. | None; fixed. | p: date; a: set |
| `time` [51] | `HH:MM:SS`. | None; `time.set_value`. | None; fixed. | p: time; a: set |
| `datetime` [28] | ISO datetime, converted to UTC. | None; `datetime.set_value`. | None; fixed. | p: timestamp; a: set |
| `update` [54] | `on` when an update exists; installed and latest version, notes, progress. | 5 features; `update.install` with version and backup; skip is handled by HA. | `firmware`. | p: versions, progress; a: install |
| `button` [21] | Last press time. | None; `button.press`. | `identify`, `restart`, `update`. | action only; the timestamp is a placeholder |
| `scene` [44] | Last activation time. | None; `scene.turn_on` with transition. | None. | a: activate(transition) |
| `notify` [40] | Last message time. | 1 feature (title); `notify.send_message`. | None. | a: send(message, title) |

**Signals, voice and models**

| Domain | State and key attributes | Features and actions | Device classes | Totem shape |
| --- | --- | --- | --- | --- |
| `infrared` [35] | Last command or signal time; an entity is an emitter or a receiver. | None; emitters send a command, receivers push timings to subscribers; consumers borrow an emitter. | `emitter`, `receiver`. | capability provider: hardware thing, used by device adapters |
| `radio_frequency` [42] | Last command or signal time; frequency ranges. | None; send and subscribe; only on-off keying today. | `transmitter`, `receiver`. | same broker, parameterised by frequency |
| `conversation` [25] | Last handled message time; chat history lives in the request, not the entity. | 1 feature (control); `conversation.process`. | None. | a: converse(text, history) -> text |
| `ai_task` [18] | Last task time. | 4 features; generate data, generate image, evaluate; structured output is a schema. | None. | a: generate(schema), image, evaluate |
| `stt` [48] | Last processed audio time. | None; six audio format capabilities; transcribe a stream, optionally with partials. | None. | a: transcribe(audio) -> text |
| `tts` [53] | Last generated audio time. | None; languages, options, voices; generate or stream audio. | None. | a: speak(text, voice) -> audio |
| `wake_word` [57] | Last detection time. | None; listens to PCM and returns the word plus unconsumed audio. | None; diagnostic category. | event source with a long-running action |
| `assist_satellite` [19] | `idle`, `listening`, `processing`, `responding`, set by the pipeline. | 2 features; announce, start conversation, ask question. | None. | p: pipeline stage; a: announce, ask |

Across the catalogue, one scalar state carries the entity's identity while richness moves into attributes; a device's shape is chosen from a closed set of domains; optional capability is a bitmask; and things that happen are stored as timestamps. Those four choices are what a generic model replaces.

## What it means for Totem

### Adapters

An HA bridge is one adapter owning a connection to an HA instance (or, later, hosting Python integrations out of process). Each entity becomes a thing, and the platform base class is adapter code: the bridge knows brightness is 1–255 and cover positions are 0–100, and normalises both into parameters and typed actions. None of that reaches the core.

The bridge also translates HA's closed vocabularies into parameter vocabularies (device class to tag, state enum to value plus vocabulary id), translates actions and target resolution into thing actions, and preserves identity so a round trip does not break HA automations. Domain and device class are the two tags that make the reverse mapping possible.

### Things

A thing is an identity, an optional parent, typed parameters and actions. That covers every row above: a light is power plus brightness plus colour; a climate is a mode plus temperatures; a camera is a state plus an asset reference; an LLM is an action taking text and returning text.

A car shows the gain. In HA it arrives as a device with a dozen or more entities: `device_tracker` for position, sensors for battery and range, binary sensors for doors, a `lock`, a `climate`, a `number` for charge limit, a `button` for remote start [29][46][20][38][24][41][21]. In Totem it is one thing with those parameters and actions, parented to the account adapter that produced it, so a flow can ask "is it locked and is the charge above 50%" without knowing HA's domains.

A bank feed fits the same shape and shows HA's limit: a balance is a `sensor` with the `monetary` class, but a transaction has fields and fits no platform well, so it lands in `event` attributes or a `todo` list [46][30][52].

### Events

Every HA state write already is an event with old state, new state and a `Context` [5][6], and the WebSocket API exposes the same stream through `subscribe_entities`, a snapshot followed by compressed deltas [8]. The bridge emits one Totem event per changed parameter, carrying thing id, parameter name, old and new value, HA context id and the adapter timestamp; `state_reported` is dropped unless a flow wants heartbeats [5].

Event-shaped domains map to events rather than states: `event` becomes a source with type and attributes, `button` and `scene` become actions that also emit an occurrence, `notify` emits a sent event, and the voice and AI domains emit request and response events beside their actions [30][21][44][40][48][53][57][18][25]. The last-seen timestamp HA keeps is derived, and belongs in a storage adapter.

Ordering needs care: HA spaces same-millisecond events by 1 ms [30], and a stream fed by several adapters needs a per-thing sequence or hybrid clock, or flows see reordered events after a reconnect.

### Flows

A flow step targets a thing, calls a named action with typed arguments, and may consume returned data [7][10]. HA resolves targets across entities, devices, areas, floors and labels with exclusions; in Totem that is a query the flow engine evaluates over thing metadata, so "all lights on this floor except the kitchen" works without the core knowing what a floor is [7][9].

HA's automations are flows over this: a state trigger is a subscription with a condition, and the action is the same action call [13]. Totem wires adapter outputs to inputs directly, so a trigger need not name a domain and an output can feed an input that is not an HA action at all.

What HA does better is the last mile: a light card knows what brightness means, and a voice assistant knows a cover is a curtain [37][26][49]. In Totem those become client capability packs, not core semantics. That is principle 9, and the main thing the bridge cannot preserve for clients expecting HA's UI.

### What is lost, what is gained

| Lost from HA | Gained in Totem |
| --- | --- |
| Domain-aware UI: light, thermostat, media and vacuum cards render from domain semantics [37][24][39]. | One model for a car, a bank feed, an LLM and a bulb, with clients rendering from capabilities. |
| Voice-assistant device mapping from domain plus device class [49][26]. | Adapters can describe devices HA has no domain for. |
| Unit conversion and long-term statistics inside the platform [46]. | Statistics become storage policy over parameter metadata, not core code. |
| Closed state vocabularies with translations, icons and validation [24][26]. | Vocabularies are versioned data, extensible per adapter, at the cost of client work. |
| Per-domain validation before dispatch (option lists, code patterns, ranges) [45][38]. | Action schemas validate generically and can express typed responses. |
| Well-known action names that automations and LLM tools rely on [7]. | Actions are discovered per thing, so an agent queries capabilities instead of assuming a name. |

## Design implications

1. **Keep three primitives and no domain enum.** A thing is `{id, parent, tags, parameters, actions}`; events are emitted by things and consumed by flows. Do not add a `kind` field the core switches on: that is the platform list in disguise.
2. **Put provenance on every parameter.** Value, unit, vocabulary, `observed_at`, source adapter, `assumed` and `stale_after`, so HA's `available`, `unknown`, `assumed_state` and `last_reported` collapse into one mechanism instead of four [2][3][5].
3. **Make capabilities schemas, not bitmasks.** Publish parameter names and action argument schemas, and reject non-matching calls before the adapter sees them, as HA does for unset features [37][26][31]; keep `supported_features` as an opaque tag for bridge fidelity.
4. **Ship vocabularies as data with versions.** Core needs only a small universal set for flow matching (on/off, open/closed, numeric comparison) plus free strings; domain vocabularies such as HVAC modes ship with adapters and clients [24][26].
5. **Do not copy the timestamp state.** `button`, `scene`, `notify`, `event`, `tts`, `stt`, `wake_word`, `ai_task` and `conversation` become event sources plus actions; a storage adapter derives "last seen" [21][30][53].
6. **Model composition explicitly.** `parent` covers hub, device and sub-thing; a capability-provider relation covers the IR/RF pattern where one adapter's thing is used by another's. Both are ordinary things, not core special cases [4][35][42].
7. **Give actions a response type and an actor.** Allow typed return data, as HA's `SupportsResponse` does, and attach actor and cause to every call for the audit trail, as HA's `Context` does [7][6].
8. **Make secrets a parameter type.** Lock and alarm actions take codes; the audit records that a code was used without storing it, and codes are validated before dispatch as HA does [38][16].
9. **Keep history and statistics in a storage adapter.** Put aggregation hints on parameters (`measurement`, `total`, `total_increasing`, `last_reset`) as metadata, and let the adapter decide what to keep, which satisfies principle 8 [46].
10. **Bound the stream at the adapter.** HA needs disabled-by-default entities, diagnostic categories and a 10,000-entity cap to stay usable [4]; let adapters mark parameters noisy or disabled, or the stream becomes the bottleneck.

## Open questions

1. **Thing granularity for the bridge.** Entity-level things with a device-level parent, device-level things with entity parameters, or both. Recommendation: entity-level things plus a device parent, which preserves HA's user customisation and keeps actions small; a device projection can be a client view [4].
2. **Where identity lives if storage is optional.** A core identity ledger conflicts with principle 8; adapter-owned identity conflicts with stable ids across adapters. Recommendation: core keeps ids and topology in memory, persisted only through a storage adapter; a storage-less install loses renames on restart.
3. **Do we reproduce unit conversion and statistics?** Recommendation: canonical units plus metadata in the core, conversion and statistics in storage and clients; this decides whether flows see native or display units [46].
4. **How closed should the universal vocabulary be?** Recommendation: close on/off, open/closed and numeric comparison, and leave the rest to adapter vocabularies [24][26].
5. **Where does area and label targeting live?** Recommendation: an API-level query evaluated by the flow engine, since principle 6 keeps fixed device types out of the core but HA shows how much users rely on area targeting [7][9].
6. **Do binary payloads travel on the event stream?** Recommendation: events carry asset references, never bytes; the adapter owns the bytes and their lifetime [23][53][34].
7. **How much HA vocabulary should be visible in Totem's own UI?** Recommendation: keep domain and device class as tags for bridge fidelity and debugging, hidden from default client views.
8. **Does salience belong in the core schema?** HA uses `entity_category` to keep settings out of dashboards, voice and area actions [4]. Recommendation: keep it in adapter metadata consumed by clients and agents.

## Sources

1. https://contributors.home-assistant.io/core/entities/
2. https://contributors.home-assistant.io/core/entities/entity-class/
3. https://contributors.home-assistant.io/core/entities/state-attributes/
4. https://contributors.home-assistant.io/core/entities/registry/
5. https://contributors.home-assistant.io/core/internals/states/
6. https://contributors.home-assistant.io/core/internals/events/
7. https://contributors.home-assistant.io/core/internals/actions/
8. https://contributors.home-assistant.io/core/internals/websocket-api/
9. https://contributors.home-assistant.io/core/integrations/area-registry/
10. https://contributors.home-assistant.io/core/integrations/actions/
11. https://contributors.home-assistant.io/core/integrations/fetching-data/
12. https://contributors.home-assistant.io/core/integrations/manifest/
13. https://contributors.home-assistant.io/core/integrations/triggers-and-conditions/
14. https://contributors.home-assistant.io/blog/2026/12/01/new-integrations-go-to-the-marketplace/
15. https://api.github.com/repos/home-assistant/core/releases/latest
16. https://contributors.home-assistant.io/core/entities/alarm-control-panel/
17. https://contributors.home-assistant.io/core/entities/air-quality/
18. https://contributors.home-assistant.io/core/entities/ai-task/
19. https://contributors.home-assistant.io/core/entities/assist-satellite/
20. https://contributors.home-assistant.io/core/entities/binary-sensor/
21. https://contributors.home-assistant.io/core/entities/button/
22. https://contributors.home-assistant.io/core/entities/calendar/
23. https://contributors.home-assistant.io/core/entities/camera/
24. https://contributors.home-assistant.io/core/entities/climate/
25. https://contributors.home-assistant.io/core/entities/conversation/
26. https://contributors.home-assistant.io/core/entities/cover/
27. https://contributors.home-assistant.io/core/entities/date/
28. https://contributors.home-assistant.io/core/entities/datetime/
29. https://contributors.home-assistant.io/core/entities/device-tracker/
30. https://contributors.home-assistant.io/core/entities/event/
31. https://contributors.home-assistant.io/core/entities/fan/
32. https://contributors.home-assistant.io/core/entities/geo-location/
33. https://contributors.home-assistant.io/core/entities/humidifier/
34. https://contributors.home-assistant.io/core/entities/image/
35. https://contributors.home-assistant.io/core/entities/infrared/
36. https://contributors.home-assistant.io/core/entities/lawn-mower/
37. https://contributors.home-assistant.io/core/entities/light/
38. https://contributors.home-assistant.io/core/entities/lock/
39. https://contributors.home-assistant.io/core/entities/media-player/
40. https://contributors.home-assistant.io/core/entities/notify/
41. https://contributors.home-assistant.io/core/entities/number/
42. https://contributors.home-assistant.io/core/entities/radio-frequency/
43. https://contributors.home-assistant.io/core/entities/remote/
44. https://contributors.home-assistant.io/core/entities/scene/
45. https://contributors.home-assistant.io/core/entities/select/
46. https://contributors.home-assistant.io/core/entities/sensor/
47. https://contributors.home-assistant.io/core/entities/siren/
48. https://contributors.home-assistant.io/core/entities/stt/
49. https://contributors.home-assistant.io/core/entities/switch/
50. https://contributors.home-assistant.io/core/entities/text/
51. https://contributors.home-assistant.io/core/entities/time/
52. https://contributors.home-assistant.io/core/entities/todo/
53. https://contributors.home-assistant.io/core/entities/tts/
54. https://contributors.home-assistant.io/core/entities/update/
55. https://contributors.home-assistant.io/core/entities/vacuum/
56. https://contributors.home-assistant.io/core/entities/valve/
57. https://contributors.home-assistant.io/core/entities/wake-word/
58. https://contributors.home-assistant.io/core/entities/water-heater/
59. https://contributors.home-assistant.io/core/entities/weather/
60. https://www.home-assistant.io/integrations/todo/
