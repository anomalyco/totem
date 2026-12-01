# Rendering things without device words

## Summary

- Every system studied turns a closed type vocabulary into UI. Home Assistant renders an entity through its domain, plus 53 tile features almost all named after a device domain [1][2]; openHAB's sitemap `Default` element maps an Item type to a control and nothing else [10]; Homey picks one of ten components from a capability type [13]; Apple and Google render only their own service and device types [16][18].
- The vocabulary lives in one of three places: client code that ships (Home Assistant cards, features and strategies) [3][5][6], a declarative component tree (openHAB pages and personal widgets) [11][12], or nowhere a third party can reach, because the platform owns the UI (Apple, Google) [15][18].
- Every generic renderer has the same shape: a small fixed set of controls, a data model that selects one, and a documented fallback when nothing matches. Home Assistant's 41 selectors fall back to a single-line text input [8]; JSON Forms and React JSON Schema Form do the same for forms, with a second "UI schema" that only describes layout and hints [22][23].
- Server-driven UI moves layout and actions to the server but not the component vocabulary: the client still ships a renderer per section type [20]. Remote DOM is how a host renders an untrusted tree while keeping the set of elements controlled [21].
- For Totem the split should be: the schema carries data shape and minimal annotations, an adapter may carry optional presentation hints and panels, clients own the control vocabulary, and the core names no device.

## How it works

Versions read on 2026-12-01: Home Assistant 2026.11.3, openHAB 5.2.5, Homey Apps SDK v3.

### Home Assistant: the domain chooses, shipped code renders

A dashboard card is data. A tile card is written as `type: tile` plus an `entity`, and its extra controls are a list of features, each with its own `type`: a vacuum gets `vacuum-commands` with a list of commands, and `features_position` chooses whether the first feature sits inline or below [1]. Colours come from a fixed token list or a hex code [1]. Nothing in the card names an implementation; the type selects the code.

The card-feature reference documents 53 feature types. Almost all are named after a device domain: five `light-*`, six `cover-*`, five `climate-*`, five `media-player-*`, four `fan-*` and three `valve-*` variants, two each for vacuum, humidifier, lock, timer and target values, plus one-offs such as `lawn-mower-commands` and `update-actions`. The genuinely generic ones are a minority: `toggle`, `button`, `numeric-input`, `select-options`, `bar-gauge` and `trend-graph` [2]. That is the clearest evidence of what "no device types" costs a presentation layer: every domain that wants a good control adds a named control to the client.

A custom card is an ordinary custom element. It receives its YAML through `setConfig(config)`, gets a new `hass` object on every state change, reports its height and grid footprint for the two view layouts, and is registered as a frontend resource then referenced as `type: custom:<tag-name>` [3]. The card can describe itself to the editor: `window.customCards` gives the picker a name, description and documentation link, `getStubConfig()` supplies a starting configuration, and `getEntitySuggestion(hass, entityId)` offers the card for an entity, after checking its domain, device class or supported features [4]. Configuration is edited through a form the card returns from `getConfigForm()`, a list of fields with `selector` objects, `visible` conditions and grouped sections [4].

That form is not arbitrary JSON Schema. It is Home Assistant's selector vocabulary: 41 selectors (`entity`, `device`, `area`, `number`, `boolean`, `select`, `icon`, `theme`, `color_temp`, `duration`, `target` and so on), each of which defines both the accepted value and the control shown for it, and a single-line text input when no selector is given [8]. A card feature follows the same pattern: it is a custom element with `setConfig`, `hass` and a `context` that carries either an `entity_id` or an `area_id`, registers itself in `window.customCardFeatures` with an `isSupported(hass, context)` predicate so the picker only offers it where it works, and can use the same config-form API [5].

Layout has its own extension point. A strategy is code that writes a dashboard configuration: a custom element with a static `generate(config, hass)` returning a dashboard, a view or a section, run every time the dashboard loads. The Overview dashboard Home Assistant builds for you, the areas dashboard, the map and the energy dashboard are all strategies [6]. The result is a starting point, not a contract: editing it makes the user "take control", after which it is no longer updated when new dashboard elements appear [1].

A panel is the largest unit: a full page next to the sidebar, a custom element receiving `hass`, `narrow` and `panel`, registered with a `module_url`. Two options are security-relevant: `embed_iframe` isolates it from the rest of the frontend, and `trust_external_script` defaults to false, so the user is asked before a script loads from another host [7].

### openHAB: a fixed element set over a typed Item

openHAB has two presentation stacks. Sitemaps are a textual DSL with 18 element types: `Frame`, `Text`, `Group`, `Switch`, `Buttongrid`, `Button`, `Selection`, `Setpoint`, `Slider`, `Colorpicker`, `Colortemperaturepicker`, `Input`, `Webview`, `Mapview`, `Image`, `Video`, `Chart` and `Default` [10]. `Default` is the generic path: it "presents an Item using the default UI representation specified by the type of the given Item", so a Dimmer becomes a slider and a Player becomes transport buttons, with slider behaviour and switch support implied rather than configured [10]. A `Group` without children opens a sub-view that renders every member through `Default`, and in that fallback the author cannot reorder, retype or insert anything [10].

The sitemap author still controls the words: `label`, `icon`, value format strings such as `[%.1f °C]`, and `mappings` that turn raw values into display text (`0 = "off"`) are set on the element, overriding the Item's own label and icon [10]. Sitemaps remain renderable by Basic UI and the mobile apps, but the docs state the main web UI cannot display them [9][10].

Main UI is the other stack. A page is a YAML component tree: `component: oh-toggle`, a `config` block naming the Item, and `slots` holding children [12]. The component reference lists 23 system components (`oh-button`, `oh-slider`, `oh-knob`, `oh-colorpicker`, `oh-player`, `oh-chart`, `oh-repeater` and so on) plus a standard library that repeats them as cards, list items and expanding cells [11]. A personal widget is the same tree with declared props, saved in the widget library, reused as `component: widget:<uid>`, and usable "as the default representation of an item" [12]. Layout pages compose those widgets; maps, floorplans, charts and tabbed pages are separate page types [9].

Above both, the Home page generates itself: three tabs view the semantic model by Location, Equipment and Properties, with expandable cards and glance badges that extract predefined information without opening the card [9]. It is openHAB's closest thing to a "no configuration" UI, driven by the model and Item types rather than by anything the binding says about presentation.

### Homey: capability plus a component hint

A Homey capability is state: a boolean `onoff`, a number `dim`, an enum `thermostat_mode`, with units, range, step, decimals and value labels declared alongside. Custom capabilities are declared in the manifest with a `type` and optionally a `uiComponent`, plus a `class` on the driver (`light`, `socket`, `lock`) [13].

The renderer is explicit about its fallback: "Homey will automatically try to find the right component, but you can override this by specifying the `uiComponent` property" [13]. There are ten components: toggle, slider, sensor, thermostat, media, color, battery, picker, ternary and button. The hint layer extends to behaviour: `uiState` says whether a boolean contributes to the device tile's visual state, `uiQuickAction` makes it quick-toggleable, and `units: "°C"` opts into automatic conversion to Fahrenheit [13]. The tile is partly platform policy: users can choose which `measure_*` or `meter_*` capability is the indicator, except when the device class is thermostat, light, lock or speaker [13].

Widgets are the escape hatch, and they are full web pages rather than a component tree: HTML/CSS/JS with an app-scoped API, a settings schema, an initial height and an optional transparent background. They require app compatibility 12.3.0 and do not work on Homey Cloud [14].

### Apple Home and Google Home: the platform owns the pixels

HomeKit's model is accessory, service, characteristic. A service is "a controllable feature of an accessory"; the services of one accessory are what Apple's Home app labels as "accessories"; a service carries `isPrimaryService` and `isUserInteractive`, and its `serviceType` is one of the values in Apple's fixed list (`HMServiceTypeLightbulb`, `HMServiceTypeSwitch`, `HMServiceTypeOutlet` and the rest) [15][16]. The Home app groups accessories by category (Lights, Security, Climate) and by Rooms and Favourites [17].

Neither Apple nor Google documents a way for an integration to ship its own views. The documented Apple route is accessory firmware that speaks HAP. A Google cloud-to-cloud integration answers intents in its own cloud, and describes each device as a fixed device type plus a list of traits [18]. Google publishes 82 per-device-type guides and 40 trait pages [19]. Device types "let Assistant know what grammar should be used", and any trait can be combined with any device type, so a light may carry `FanSpeed` [18]. What the Home app draws from that is Google's code, not the integration's. How Apple lays out a given service is not published at all; treat any specific claim about it as unverified.

The consequence: these two never let a third party describe presentation, so there is no vocabulary to negotiate, and no way to represent anything outside their type list.

### Server-driven UI and the two-artefact form

Airbnb's Ghost Platform is the canonical public description. A response carries screens, each with a layout chosen per form factor; a layout places sections; sections are a union of types, independent of the screen and reusable across layouts; a `SectionComponentType` decides how a section's data model is rendered, so one `TitleSection` can render with or without a brand style; and an `IAction` describes what a tap does, with generic actions (navigate, scroll) that features extend [20]. The stated motivation is parity across web, iOS and Android and the mobile release problem [20].

Two limits matter for Totem. First, SDUI moves the *choice* of component to the server but not the *set* of components: every section type and layout still needs a renderer that ships with the client, so a genuinely new control is still a client release (inference from [20]). Second, the schema is the contract and must be versioned and additive, or old clients break.

The form-shaped version separates two artefacts explicitly. JSON Forms renders a form from a data schema and a *UI schema* describing order, visibility and layout, both interpreted at runtime [22]. React JSON Schema Form generates a form "for any data, sight unseen" from a JSON Schema, with a `uiSchema` for customization [23]. In both, the data schema alone produces something usable; the UI schema only improves it.

Remote DOM addresses the security question when the description is code rather than data: a sandboxed JavaScript environment builds a tree of DOM elements, and the host page renders it into "a controlled set of UI elements", so the untrusted side never touches the main document [21].

### The five renderers compared

| | Unit the client renders | Who picks the control | Extension point | Third-party UI |
| --- | --- | --- | --- | --- |
| Home Assistant | entity (domain + attributes) | core frontend, per domain; 53 features | cards, features, strategies, panels, all shipped JS [3][5][6][7] | yes, as code |
| openHAB | Item (type + state) | sitemap element named by the author, or `Default` by Item type [10] | personal widgets and page YAML; sitemap DSL [10][11][12] | yes, declarative |
| Homey | capability | Homey, by capability type; `uiComponent` overrides [13] | widgets as web pages [14] | yes, as a web page |
| Apple Home | service / characteristic | Apple, by service type [15][16] | none documented | no |
| Google Home | device type + traits | Google, from the trait list [18][19] | none documented | no |

## What it means for Totem

**Rendering is a subscription, not a core feature.** A client adapter subscribes to the schemas it can draw and renders the latest retained event for each (id, schema). A control that acts emits a `request` event and renders the confirmation that comes back: the request lifecycle C2 in [SYNTHESIS](../SYNTHESIS.md), accepted then completed or failed. No new primitive is needed. The client is an adapter under principle 1, and a core that knows no device is principle 6 holding.

**Presentation is data about a thing, and it must be optional.** Every system above has a fallback: openHAB's `Default` [10], Homey's automatic component choice [13], Home Assistant's text input when a selector is missing [8]. Totem needs that guarantee at the schema level, because someone else's adapter will be newer or older than the client. A schema with a type and a title should render; hints only make it nicer.

**Three levels must stay separate.** The evidence separates them, though not always cleanly:

| Level | What it says | Where it lives in Totem | Prior art |
| --- | --- | --- | --- |
| Data shape | boolean, number with range and unit, enum, string, timestamp, stream, request | the schema itself, plus standard annotations | JSON Schema [22][23], Homey capability types [13] |
| Control | which widget draws it and what it binds to | the client's fixed vocabulary, selected by shape or by hint | HA features [2], Homey `uiComponent` [13], openHAB components [11] |
| Domain word | "brightness", "tilt", "fan speed", "hvac mode" | an optional vocabulary pack or the adapter's hints, never the core | HA's 53 domain features [2], Apple service types [16] |

**One schema to one control is not enough.** A colour wheel binds hue, saturation and brightness; a thermostat binds target, current, mode and action; a media control binds playback state, now playing, volume and source. Home Assistant can express these because the *domain object* is the unit and its attributes hang off it [1][2]; openHAB can because the sitemap author names one element against one Item and accepts the coupling [10]. In a thing-is-a-set-of-schemas model, a control therefore has to be a binding: several input schemas, one or more output requests. That is a small many-to-many map, close in shape to a flow, and it is the thing `presentation@1` actually has to describe.

**Panels are a different risk class from hints.** A hint is data a client interprets; a panel is either a component tree the client renders or code the client runs. Home Assistant exposes both ends of that: declarative strategies that return a dashboard configuration [6], and panels that can be iframed with external scripts untrusted by default [7]. Remote DOM shows the middle path, where untrusted code builds a tree the host maps to a controlled element set [21]. For Totem, the declarative tier costs nothing conceptually — it is events — while the code tier is an adapter with a grant, not a bundle of JavaScript handed to every client.

**Streams constrain what a panel may hold.** A camera tile is a stream handle, which PRIMITIVES invariant 10 makes a short-lived capability bound to a grant epoch. A panel that caches a handle across a revocation breaks that invariant, so it must request a fresh handle through the same subscription path as everything else, and a client that cannot render a stream must still show the event's other fields.

**Grouping comes from paths and relations, not from a type list.** openHAB generates Location, Equipment and Property tabs from its model [9]; Apple has rooms and categories [17]; Home Assistant's areas dashboard is one of its built-in strategies [6]. Totem already has the path tree for mounting and `relations@1` schema data for meaning (PRIMITIVES, and topic 23). A default view should be generated from those, not from a hard-coded taxonomy.

**What does not generalise.** A generic renderer produces well-labelled controls. It does not produce the thing a person wants on a wall tablet: one card saying "living room is warm, the window is open, the blinds are half down". Every system studied buys that with domain knowledge somewhere — frontend code, a widget library, a platform type list. Totem cannot avoid the purchase, only choose where to book it: an adapter-supplied card, or an agent that composes a view, which principle 10 already points at.

## Design implications

1. **Add one optional `presentation@1` schema, owned by the adapter, keyed by path and schema.** Its fields should be only what a client cannot derive: `label`, `short_label`, `icon`, `group`, `order`, `salience`, `hidden`, `control` (a hint from the client vocabulary), `bind` (the other paths and schemas a composite control needs), `emit` (the request schema a control sends), and `format` (unit override, precision, enum labels). Everything else comes from the schema. Absent hints must never make a thing invisible.

2. **Fix the client vocabulary by data shape, and publish it as a versioned list.** Boolean, bounded number, unbounded number, enum, string, timestamp and duration, colour, stream, request, collection, and opaque. A client advertises which control versions it implements when it connects; the server sends hints it knows the client can use. This is the selectors lesson [8] with the device words removed.

3. **Make every schema renderable alone.** A schema's standard annotations must include a title, a unit, a range and step for numbers, a label per enum value, writability, and its kind (state, event, request, stream). With those, an unknown adapter from an unknown vendor produces a read-only row with a value, not a blank card. The default when a hint is unknown should be the generic control, then the raw value, in that order.

4. **Let a hint name a composite binding, not a device.** A thermostat or colour control is a `bind` over several schemas plus one `emit`. Keep the binding declarative, so a client without that control can fall back to rendering each bound schema separately in the same card. Do not let an adapter name a device type and expect the client to know what to do with it.

5. **Separate adapter hints from view overrides, and let the view win.** openHAB's sitemap overrides the Item's label and icon per element [10]; Home Assistant's tile sets `state_content`, `color` and `features` per card [1]. Totem should keep the adapter's hints as defaults and store the user's view as its own record, so changing a dashboard never rewrites the adapter's description of a thing.

6. **Represent views and dashboards as data, generated by an adapter, with an explicit "take control".** Home Assistant's strategies regenerate on every load and stop updating once the user takes control [1][6]. A `home` strategy adapter can generate a default view from the path tree, relations and salience; taking control copies the generated record so later adapter changes do not rearrange someone's wall tablet.

7. **Ship two panel tiers, and only one of them by default.** Tier 1 is a declarative component tree over the client's vocabulary: no code, fully themed, accessible for free, and carried over the event stream like any other record. Tier 2 is adapter-supplied code in an isolated frame, installed only with an explicit grant, subscribing through the normal API and never holding a stream handle past its epoch. Home Assistant's `embed_iframe` and `trust_external_script` show that the host must choose explicitly [7]; Remote DOM shows how to keep the element set controlled [21].

8. **Define `form@1` for `ask` and for request arguments.** A grant can be `ask` (invariant 8), and an agent acting on someone's behalf will sometimes need a parameter it does not have. Both need a form any client can render: a list of typed fields using the same control vocabulary, with labels supplied by the requesting adapter. Home Assistant's selector schema is the working precedent [8].

9. **Negotiate, and evolve additively.** `presentation@1` and `form@1` follow the schema rule already in PRIMITIVES (major in the name, translation adapters between majors). Clients must ignore unknown hint fields; a new hint must never be required to render an existing schema. SDUI's failure mode is a client that cannot parse a new section type [20]; the fallback in implication 3 is the defence.

10. **Keep words and numbers out of the core and out of the protocol.** Labels, enum names and icons come from the adapter; number formatting, dates and units come from the client's locale. Home Assistant already does the second half with formatters such as `hass.formatEntityState()` [3], and openHAB's format strings show the cost of putting them in the layout instead [10].

11. **Do not add a "dashboard" primitive.** A view is a record: a list of control bindings plus layout hints, stored by a storage adapter if one is installed, generated by an adapter if not. Nothing in the six primitives needs to change, and principle 8 stays true: remove storage and the default view is regenerated on connect.

## Open questions

1. **Do hints belong in the adapter manifest or in events?** Options: (a) static hints in the manifest, signed with the adapter, plus `presentation@1` events for overrides; (b) everything as events. (a) matches Homey's manifest-declared capabilities [13] and is easier to reason about at install; (b) lets a hint change without reinstalling. Recommendation: (a), with the manifest as the initial `presentation@1` value.

2. **How much domain vocabulary may Totem ship?** Options: (a) generic controls only, and accept plain cards; (b) an optional "vocabulary pack" adapter providing named composite controls and words for common families, installed by default but removable; (c) named schemas such as `light@1` in the core set. Recommendation: (b). It keeps principle 6 intact, gives a good first-run experience, and makes the cost of each domain word visible in one place instead of scattered across clients.

3. **Should tier-2 panels exist at all?** They are the only way to reach a vendor's own UI, and they add a security and accessibility surface the grant model does not fully cover, because a panel's DOM is outside the bus. Options: (a) never; (b) isolated frame with its own grant and protocol version; (c) code that runs as a server-side adapter returning a declarative tree. Recommendation: ship tier 1 first, then (b) behind an explicit install-time grant, with (c) as the answer for anything needing real logic.

4. **Who decides what is on the home view?** Options: the adapter's `salience` hint, a client heuristic over event frequency, or an agent that composes a view (principle 10). The first is predictable, the third is the product. Recommendation: adapter hints for the default, with the agent producing a view *record* the user can accept, so "it drives things for you" never means an unexplainable layout.

5. **Is a client-side extension an adapter?** A custom card is code shipped to every client, outside the event stream and outside grants, while principle 1 says every unit of extension is an adapter. Either client extensions become adapters with a manifest, grants and declared control versions, or Totem keeps extension on the server side. Decide before publishing a panel API.

6. **Who guarantees accessibility and localisation of a generic renderer?** The pages opened here state no accessibility conformance requirement for third-party cards or widgets; Home Assistant's guidance is styling and sizing [3][4]. If Totem ships one default client, it can own this; if clients are third-party adapters, the contract needs an explicit minimum (labels, roles, keyboard, reduced motion), which is unverified across the ecosystems studied.

## Sources

1. https://www.home-assistant.io/dashboards/tile/
2. https://www.home-assistant.io/dashboards/features/
3. https://contributors.home-assistant.io/frontend/custom-ui/card/
4. https://contributors.home-assistant.io/frontend/custom-ui/card-editor/
5. https://contributors.home-assistant.io/frontend/custom-ui/card-feature/
6. https://contributors.home-assistant.io/frontend/custom-ui/strategy/
7. https://contributors.home-assistant.io/frontend/custom-ui/panel/
8. https://www.home-assistant.io/docs/blueprint/selectors/
9. https://www.openhab.org/docs/ui/
10. https://www.openhab.org/docs/ui/sitemaps
11. https://www.openhab.org/docs/ui/components/
12. https://www.openhab.org/docs/ui/personal-widgets
13. https://apps.developer.homey.app/the-basics/devices/capabilities
14. https://apps.developer.homey.app/the-basics/widgets
15. https://developer.apple.com/documentation/homekit/hmservice
16. https://developer.apple.com/documentation/homekit/accessory-service-types
17. https://www.apple.com/home-app/
18. https://developers.home.google.com/cloud-to-cloud/primer/device-types-and-traits
19. https://developers.home.google.com/cloud-to-cloud/traits
20. https://medium.com/airbnb-engineering/a-deep-dive-into-airbnbs-server-driven-ui-system-842244c5f5
21. https://github.com/Shopify/remote-dom
22. https://jsonforms.io/docs/
23. https://rjsf-team.github.io/react-jsonschema-form/docs/
