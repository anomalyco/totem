# Home Assistant's integration catalogue as data

## Summary

- On 2026-12-01 the documentation listed **1,453** integration pages and the core repository's generated index held **1,451** entries, of which **1,248** declare an IoT class [1][2][5].
- The catalogue is **54.9% local and 40.9% cloud**: local polling 428, cloud polling 396, local push 257, cloud push 114, assumed state 33, calculated 20 [2].
- **629 entries (43.3%) are typed hub** and 338 (23.3%) device: Home Assistant's unit is the gateway, bridge or account, not the bulb [2][5].
- Install counts are an opt-in sample: **593,244 of 748,388 installations (79.3%)** share integration usage, and Home Assistant estimates that fewer than a quarter of users opt in at all [3][4]. The top eight entries are Home Assistant's own services and defaults; Google Cast is the first device ecosystem, at 51.0% [3].
- Home Assistant publishes no device count per integration. Counting entity-platform modules, the broadest integrations are **MQTT (29), ESPHome (26), SmartThings (19) and Matter, Tuya and ZHA (18 each)** [9].

## How it works

### Two catalogues of the same thing

Home Assistant ships the catalogue twice. The documentation site publishes one page per integration; the core repository generates a machine-readable index from each integration's manifest. On 2026-12-01 the documentation listed 1,453 unique pages under /integrations/, with release 2026.11.3 in the site header [1]. At commit fcfe0cb, dated the same day, the generated index expands to 1,451 entries [2][8].

The index is one JSON object keyed by domain [2]. Some keys hold a brand family with several integrations nested inside, so 1,282 top-level keys become 1,451 entries. Of those, 170 are virtual integrations: manifest-only entries with no code that point at the integration which really supports the product, either by naming it or by listing the standards it speaks [5]. Another 20 are brand entries that carry only a list of IoT standards and no implementation, and 13 are hardware, system and script entries. The remaining 1,248 declare an iot_class, which the manifest reference calls required for every integration that connects to something [5]. That is the number this file divides by IoT class, and the one to keep in mind whenever a count appears below.

| Measure | Count |
| --- | --- |
| Integration pages in the documentation | 1,453 |
| Entries in the generated core index | 1,451 |
| Entries typed virtual (manifest only, no code) | 170 |
| Brand entries with only an IoT-standards list | 20 |
| Entries that declare an iot_class | 1,248 |
| Entries that declare a config flow | 974 |
| Helper integrations, held in a separate map | 29 |

The two totals differ for ordinary reasons: 43 documentation pages have no entry in the index (helpers, and pages that cover several domains such as Alexa and Google Assistant), while 41 index entries have no page in that crawl, including DVLA, added in the same commit [1][2][8]. Helpers such as input_boolean, derivative and utility_meter live in their own map rather than the integration map [2].

### What a manifest declares

A manifest is a small declarative record: name, domain, iot_class, integration_type, categories, config_flow, quality_scale, requirements and dependencies [5]. Hassfest, the in-repo validator, checks the fields; for categories it enforces one to three entries and known values [5][6]. Two of those fields carry most of the architectural information: iot_class says how the integration talks to the world, and integration_type says what one config entry represents.

### IoT class: where the data comes from and how it behaves

The six values are defined in the manifest reference [5]:

| Value | Meaning [5] |
| --- | --- |
| local_polling | Talks directly to the device and asks for updates at an interval |
| local_push | Talks directly to the device, which reports changes itself |
| cloud_polling | Goes through the cloud and asks for updates at an interval |
| cloud_push | Goes through the cloud, which reports changes itself |
| assumed_state | Cannot read the state, so it assumes the state of the last command |
| calculated | Does not talk to anything; it computes a result |

Across the 1,248 integrations that declare one [2]:

| IoT class | Integrations | Share |
| --- | --- | --- |
| local_polling | 428 | 34.3% |
| local_push | 257 | 20.6% |
| cloud_polling | 396 | 31.7% |
| cloud_push | 114 | 9.1% |
| assumed_state | 33 | 2.6% |
| calculated | 20 | 1.6% |

Read as two numbers: 685 integrations (54.9%) talk to the local network or a local radio, and 510 (40.9%) talk to a cloud service. Polling is the largest single style at 824 integrations (66.0%), against 371 (29.7%) that are pushed to. A platform that treats an outbound poll as just another adapter inherits the largest group in this catalogue without a second mechanism (principle 5). The remaining 53 (4.2%) are the two classes where the state is never observed directly.

### Integration types

| Type | Entries | Share of 1,451 |
| --- | --- | --- |
| hub | 629 | 43.3% |
| device | 338 | 23.3% |
| service | 288 | 19.8% |
| virtual | 170 | 11.7% |
| (none declared) | 20 | 1.4% |
| hardware | 6 | 0.4% |

The definitions are short [5]: a device integration represents one device per config entry, a hub is a gateway to several devices or services, a service integration represents one service per entry, and a virtual integration is a manifest with no code. The hub entry is the interesting one: at 629 entries it is nearly twice as common as the single-device entry, so Home Assistant's unit of integration is the account, bridge or protocol, not the bulb.

### Categories

Categories are browsing metadata, not a type system. The documentation is explicit that a category describes the product or service, not the entities an integration creates: a thermostat brand is Climate even when it also creates sensors and switches [6]. An integration lists one to three categories, the first is primary, and entity, system and virtual integrations have none [5][6]. Across the whole index, 1,157 entries list one category, 214 list two, 59 list three and 21 list none [2].

There are 28 top-level categories and 61 subcategories in use [2]. Counted once per top-level category, with cloud share as the proportion whose IoT class is cloud_push or cloud_polling:

| Category | Integrations | Cloud share |
| --- | --- | --- |
| Computers & network | 156 | 31% |
| Energy | 132 | 42% |
| Media & entertainment | 130 | 12% |
| Climate | 128 | 38% |
| Security & safety | 80 | 31% |
| Weather & alerts | 71 | 92% |
| Presence & location | 67 | 24% |
| Hubs & protocols | 65 | 15% |
| DIY & makers | 58 | 12% |
| Lighting | 58 | 7% |
| Sensors | 56 | 30% |
| Vehicles & transport | 55 | 93% |
| Plugs & switches | 54 | 20% |
| Messaging & notifications | 47 | 85% |
| Water | 45 | 58% |
| Appliances & cleaning | 38 | 47% |
| Productivity & information | 33 | 64% |
| AI & voice | 33 | 61% |
| Blinds & curtains | 29 | 31% |
| Health & wellbeing | 20 | 45% |
| Garden & plants | 19 | 53% |
| Finance | 15 | 93% |
| Buttons & remotes | 15 | 20% |
| Local services | 13 | 100% |
| News & social media | 10 | 100% |
| Helpers | 9 | 0% |
| Other ecosystems | 6 | 17% |
| Pets | 5 | 80% |

The column sums to 1,447 rather than 1,248 because a minority of integrations list more than one category.

The cloud share is the part worth staring at. Finance (93%), vehicles and transport (93%), weather (92%) and messaging (85%) are effectively cloud-only; lighting (7%), DIY and makers (12%) and hubs and protocols (15%) are effectively local. Home Assistant is not one catalogue with a cloud option. It is two populations that happen to share a UI.

### Installations

Analytics is opt-in. An installation sends a payload 15 minutes after start and then every 24 hours, and only aggregated totals are published [7]. On 2026-12-01 the integrations dashboard reported 593,244 of 748,388 installations (79.27%) sharing integration usage, compared with 2026-11-01, and warned that installations which stop reporting are counted for up to 60 days, so declines arrive late [3]. The analytics home page put the active installation count at 749,225 and estimated that fewer than a quarter of all Home Assistant users opt in at all [4].

| Rank | Integration | Domain | Installations | Share of sharing installs |
| --- | --- | --- | --- | --- |
| 1 | Sun | sun | 591,148 | 99.6% |
| 2 | Backup | backup | 568,269 | 95.8% |
| 3 | Google Translate text-to-speech | google_translate | 551,646 | 93.0% |
| 4 | Mobile App | mobile_app | 509,984 | 86.0% |
| 5 | Meteorologisk institutt (Met.no) | met | 495,637 | 83.5% |
| 6 | Radio Browser | radio_browser | 494,644 | 83.4% |
| 7 | Home Assistant Supervisor | hassio | 476,593 | 80.3% |
| 8 | Shopping list | shopping_list | 458,487 | 77.3% |
| 9 | Google Cast | cast | 302,821 | 51.0% |
| 10 | Bluetooth | bluetooth | 288,787 | 48.7% |
| 11 | MQTT | mqtt | 285,573 | 48.1% |
| 12 | Matter | matter | 251,295 | 42.4% |
| 13 | Template | template | 240,534 | 40.5% |
| 14 | Thread | thread | 226,960 | 38.3% |
| 15 | Input boolean | input_boolean | 222,040 | 37.4% |
| 16 | UPnP/IGD | upnp | 189,716 | 32.0% |
| 17 | Group | group | 183,755 | 31.0% |
| 18 | Tuya | tuya | 175,254 | 29.5% |
| 19 | Internet Printing Protocol (IPP) | ipp | 172,598 | 29.1% |
| 20 | ESPHome | esphome | 163,793 | 27.6% |

Read the top of the table as what a typical installation has switched on, not what people bought. The first eight entries are Home Assistant's own services and defaults: sun, backup, Google Translate text-to-speech, the companion app, met.no weather, Radio Browser, Supervisor and the shopping list. Sun, Bluetooth and the companion app are dependencies of the default_config integration, so their counts measure defaults rather than choice [10]. The first integration that represents consumer hardware is Google Cast at 51.0%.

The dashboard lists 1,270 domains against 1,451 in the index [2][3]. The gap is mostly virtual aliases and brand-only entries, plus integrations too new to have accumulated reporters.

### Which integrations cover the most devices

Home Assistant does not publish a device count per integration. Analytics counts installations, not things, and no public dataset I found reports how many bulbs or cars sit behind an adapter. The closest reproducible measure is how many entity platforms an integration implements: each platform module, such as light, climate, sensor, lock or vacuum, is one kind of thing the adapter can expose. Counting the modules in each integration directory at commit fcfe0cb against the platform names in the same commit's generated entity_platforms.py gives the table below, which lists every adapter with 14 or more modules. Test fixtures (demo, kitchen_sink) and helpers (template, group) are excluded because they are not device adapters; the next adapters down have 13.

| Integration | Domain | Type | IoT class | Installations | Entity platform modules |
| --- | --- | --- | --- | --- | --- |
| MQTT | mqtt | service | local_push | 285,573 | 29 |
| ESPHome | esphome | device | local_push | 163,793 | 26 |
| SmartThings | smartthings | hub | cloud_push | 61,125 | 19 |
| Matter | matter | hub | local_push | 251,295 | 18 |
| Tuya | tuya | hub | cloud_push | 175,254 | 18 |
| Zigbee Home Automation | zha | hub | local_polling | 149,266 | 18 |
| KNX | knx | hub | local_push | 9,402 | 17 |
| Shelly | shelly | device | local_push | 151,336 | 17 |
| HomeKit Device | homekit_controller | device | local_push | 86,863 | 16 |
| Z-Wave | zwave_js | hub | local_push | 47,448 | 15 |
| Homee | homee | hub | local_push | 436 | 15 |
| deCONZ | deconz | hub | local_push | 3,007 | 14 |
| SwitchBot Bluetooth | switchbot | device | local_push | 26,075 | 14 |
| Xiaomi Home | xiaomi_miio | hub | local_polling | 11,530 | 14 |
| HomematicIP Cloud | homematicip_cloud | hub | cloud_push | 8,197 | 14 |

Two caveats. A module is a kind of entity, not a device model: a radio hub that passes through whatever it discovers can support thousands of models with the same module count, so this measures breadth of thing kinds rather than depth of product support. And the metric is derived here from the source tree, not published by Home Assistant [9].

By that measure the broadest adapters are the generic ones: MQTT (29 platform modules), ESPHome (26), SmartThings (19), then Matter, Tuya and ZHA (18 each). The install data tells the same story: MQTT is present in 48.1% of sharing installations, Matter in 42.4%, Tuya in 29.5%, ESPHome in 27.6%, Shelly in 25.5% and ZHA in 25.2% [3]. Hubs and protocols is also the most hub-dense category: 65 integrations, of which 59 are typed hub [2].

## What it means for Totem

**"Everything is an adapter" is already how a catalogue this size is built, but Home Assistant's adapter is a plugin.** Every one of the 1,248 typed integrations is a manifest plus code that plugs into a fixed core with fixed entity platforms. The count is not the lesson; the shapes are.

**Adapters stack, but Home Assistant only models one level.** A hub owns devices, and 629 entries are hubs. Yet hub is a type on the same footing as device, not a composition rule: nothing in the manifest describes a parent adapter owning child adapters, and the nesting is implicit in code. Totem's principle 2 makes explicit what HA's data shows is the majority case.

**Push or pull must not matter, and the data says it nearly does not.** Two thirds of the catalogue polls. If a poll is an adapter with a schedule that emits events, the core never learns whether a thing is a light switch or a utility meter API that answers once a minute.

**Events need a confidence dimension.** The 33 assumed-state and 20 calculated integrations are Home Assistant admitting that for 4.2% of its catalogue no observation exists. Today that distinction lives in a manifest field and in entity behaviour. In an event stream it has to live in the event: a command that was sent, an observation that came back, and a value that was derived are three different facts.

**Generalise to things, but the long tail is brands.** Categories describe products rather than entity types, which is the right instinct [6]. The vehicles and transport category is 55 integrations at 93% cloud: the car is already just another thing, but every car brand is its own adapter, its own credentials and its own polling loop. That is the tail Totem's "generalise again" principle is aimed at.

**A catalogue is a product in itself.** Home Assistant maintains 170 aliases and 20 brand-only entries so that a user typing a brand name lands on the right integration [2][5]. Discovery metadata is not overhead; it is what makes 1,451 entries usable.

## Design implications

1. **Split iot_class into three adapter-manifest fields.** Reach (local or cloud), delivery (push or pull) and confidence (observed, assumed or calculated) are independent questions that HA's single enum conflates: local_push and cloud_push differ only in reach, while assumed_state and calculated say nothing about reach. Keep a one-way mapping from HA's six labels for importing existing metadata, but do not make the six the core vocabulary.

2. **Make nesting the composition mechanism.** An adapter should be able to declare child adapters, as a Hue bridge owns lights, and the runtime should create and destroy them with the parent, bubbling their events. HA's 629 hubs show this is the normal case; a flat registry with a hub flag will not survive the second level.

3. **Add alias adapters.** A manifest-only adapter with no code that resolves a brand or standard to the adapter that implements it covers HA's 170 virtual entries and 20 brand entries without new code. Flag them separately in the catalogue and do not let them hold permissions or credentials.

4. **Represent a poll as an adapter, not a scheduler setting.** A polling adapter owns its interval and emits one event per successful read. This keeps principle 5 out of the flow engine: flows subscribe to the adapter's output whether it pushes or polls.

5. **Emit commands, observations and derivations as distinct event kinds.** An assumed-state adapter can then record "commanded" without pretending it observed anything, and a calculated integration can record a derivation with its inputs. This is the only honest way to carry HA's last two classes into an event-sourced core.

6. **Keep categories out of the core schema.** Store them on the adapter as discovery metadata, the way HA does, and never use them to type things. Principle 6 says a light is a thing with parameters; a category is a shelf, not a type.

7. **Scope credentials and audit to the adapter instance.** With 40.9% of integrations cloud-bound, and finance, vehicles and weather above 90%, four in ten adapters will hold a token to somebody else's service. Grant and revoke per adapter, and log every action it takes on the user's behalf (principle 10).

8. **Count things per adapter locally.** Since Home Assistant publishes no device counts, the only honest coverage metric is one Totem collects itself: how many things each adapter instantiated. Publish aggregates only with consent, and never as a per-install fingerprint.

## Open questions

1. **Copy HA's six IoT classes, or split them?** Options: adopt the enum verbatim (familiar, importable, but conflates reach, direction and confidence); or use three fields with a translation table (more precise, more to explain). Recommendation: three fields, with HA's labels accepted on import.

2. **One adapter per brand, or per protocol plus alias manifests?** Home Assistant has 1,451 entries, of which 1,248 declare an IoT class, roughly one per provider. Options: mirror that (predictable, but 1,200 adapters to maintain); or build protocol and transport adapters and let alias manifests carry brands (fewer adapters, more configuration surface). Recommendation: protocol adapters plus aliases, with brand code only where the API genuinely differs.

3. **Do aliases count as adapters for permissions and audit?** Options: treat them as first-class adapters (simple catalogue, muddled audit), or as catalogue-only entries that resolve to a target (clean audit, one more concept). Recommendation: catalogue-only, with the target adapter owning the grant.

4. **Do we reuse HA's 28 categories?** Options: reuse the taxonomy (free familiarity, but it is shaped around HA's catalogue and principle 12 says write our own); or define a small Totem taxonomy and map to HA's for import. Recommendation: our own, with a mapping table.

5. **What is Totem's device-coverage metric?** Options: things per adapter (honest, but not comparable across installs), entity-platform modules as above (cheap, comparable, but a proxy), or nothing. Recommendation: things per adapter locally, aggregated only with consent; do not publish a module-count league table as if it were device support.

6. **How do adapters survive core versions?** Home Assistant validates manifests in-tree at each monthly release, and the docs are versioned with the product (2026.11.3 at the time of writing) [1][5]. It is unverified how out-of-tree integrations are protected from breaking changes. Options: pin adapters to a core API version, or negotiate capabilities at load. Recommendation: version the adapter manifest and negotiate at load; the alternative breaks every adapter on every release.

## Sources

1. Home Assistant integrations index, https://www.home-assistant.io/integrations/ (retrieved 2026-12-01; page shows release 2026.11.3)
2. Generated integration index at commit fcfe0cb, https://raw.githubusercontent.com/home-assistant/core/fcfe0cb6100bcb58d209026c02a07d2370731674/homeassistant/generated/integrations.json
3. Home Assistant Analytics, integrations, https://analytics.home-assistant.io/integrations (retrieved 2026-12-01; comparison baseline 2026-11-01)
4. Home Assistant Analytics, installations, https://analytics.home-assistant.io/ (retrieved 2026-12-01)
5. Integration manifest reference, https://contributors.home-assistant.io/core/integrations/manifest/ (last updated 2026-10-20)
6. Integration categories, https://contributors.home-assistant.io/core/integrations/categories/
7. Analytics integration documentation, https://www.home-assistant.io/integrations/analytics/
8. Commit metadata for the generated index, https://api.github.com/repos/home-assistant/core/commits?path=homeassistant/generated/integrations.json&per_page=1
9. Core source tree at commit fcfe0cb, https://api.github.com/repos/home-assistant/core/git/trees/fcfe0cb6100bcb58d209026c02a07d2370731674?recursive=1
10. default_config manifest at commit fcfe0cb, https://raw.githubusercontent.com/home-assistant/core/fcfe0cb6100bcb58d209026c02a07d2370731674/homeassistant/components/default_config/manifest.json
