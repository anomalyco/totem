# openHAB in depth

## Summary

- openHAB is link-centric: bindings turn protocols into Things and Channels, Items hold one typed state, and a Link (one Channel, one Item, one optional Profile) is the only path between them [1][2][3].
- Profiles are the closest prior art for "adapters on adapters": typed, configurable, per-link transform instances contributed by the framework, bindings and third parties, with their own lifecycle and optional transient state [4][6][24]. They are also only one deep: one per link, no path, no events of their own, and no stacking without an intermediate Item [6][30][31].
- Above the link, openHAB is event-shaped: rules subscribe to the bus, a WebSocket client can read it raw, and persistence is an optional Item-level service [11][18][13].
- The semantic model is Group membership plus tags against a small core vocabulary, propagated from Thing and Channel types to Items [9][10].
- The add-on store and Community Marketplace are two trust models: distribution features versus forum topics linking jars, governed by prose rules rather than permissions [16][22][36].

## How it works

This describes openHAB 5.2.5 (stable) and 5.3.0.M5 (milestone) as of 2026-12-01 [39]; 5.0.0 shipped on 2025-07-21 [40]. The core is EPL-2.0 [43].

### The stack: binding, Thing, Channel, Item, Link

A **binding** is an add-on that integrates an external system. It implements a `ThingHandlerFactory`, registers it as an OSGi service, and answers whether it supports a Thing type and whether it can create a handler for a Thing [7]. Thing and Channel structure is declared in XML types [7][8]. An official add-on also carries an `addon.xml` descriptor that declares its type, connection kind (local, cloud or hybrid) and discovery methods; the Hue binding declares mDNS and UPnP discovery for its bridge [44].

A **Thing** is a configured instance: configuration, label, Channels and a status [2]. The status is richer than a boolean: UNINITIALIZED, INITIALIZING, UNKNOWN, ONLINE, OFFLINE, REMOVING and REMOVED, plus a detail such as COMMUNICATION_ERROR, CONFIGURATION_ERROR, BRIDGE_OFFLINE or GONE [2].

A **bridge** is a Thing other Things depend on, such as a gateway or cloud account [2]. The framework initializes a bridge handler before its children's handlers and disposes it after all of them, and notifies it when a child is initialized or disposed [7]. Child handlers are told when the bridge goes ONLINE or OFFLINE [7]. This is openHAB's "adapters stack", built from ordinary Thing machinery.

A **Channel** is one function of a Thing, such as colour temperature or power [1]. Its kind is state (commands and updates) or trigger (events such as PRESSED, no state) [4]. Trigger types declare event options, and the framework ships system trigger types for raw buttons and rockers [8]. A channel type can carry up to two default semantic tags, a Point and an optional Property, which linked Items inherit [8].

An **Item** is the functional entity that rules, UIs and persistence work with [1][3]. The documentation lists fourteen types: Call, Color, Contact, DateTime, Dimmer, Group, Image, Location, Number, dimensioned Number, Player, Rollershutter, String and Switch [3]. An Item has one state; other accepted types are views. Color keeps HSB and converts to OnOff and Percent, Dimmer keeps Percent, Rollershutter keeps Percent and converts to UpDown [3]. Groups nest and can derive state from members [3]. Items carry metadata in arbitrary namespaces with a main value and optional key/value pairs [3].

A **Link** joins exactly one Channel and one Item; a Channel may link to several Items and an Item to several Channels [1]. Its configuration object holds the profile and its parameters [31]. Two further policies are configured here: `autoupdate`, which allows the framework to predict state after a command, and `expire`, which posts a state or command after inactivity [4].

| openHAB | What it is | Closest Totem idea |
| --- | --- | --- |
| Binding | Add-on with a handler factory and XML types | Protocol adapter |
| Thing | Configured instance with status and Channels | A thing owned by an adapter |
| Bridge | Thing that owns Things, with ordered lifecycle | Parent adapter owning child adapters |
| Channel | Typed endpoint, state or trigger | Input or output schema on a thing |
| Item | Named, typed state cell with tags and metadata | Retained schema at a path |
| Link | One Channel to one Item plus configuration | A flow with one route |
| Profile | Per-link transform instance | An inline transform adapter |
| Rule | Trigger, condition and action modules | A flow plus policy |
| Persistence service | Item store with strategies and filters | Storage adapter |

### Direction, fan-out and autoupdate

A command on an Item reaches every Channel linked to it; a state update or command from a binding reaches every Item linked to that Channel, and each hop runs that link's own profile instance [30]. The communication manager skips the link whose Channel is the event's source, which is the loop guard for an Item linked to several Channels [30]. A command can therefore reach several devices at once.

Autoupdate normally predicts rather than writes. A binding declares per Channel type or Channel whether the framework should predict state: `veto` (the handler reports state itself), `default` (the framework decides) or `recommend` (the binding sends no updates) [8]. The Item can override it with `autoupdate="false"` or `"true"` [4]. With the normal `default` policy and an online Channel, the framework posts an `ItemStatePredictedEvent`, which announces the likely outcome and changes no Item state [47]. A real state update, which does change the Item and can re-enter the link graph [30], is posted only when no Channel will report (nothing linked, or every online Channel is `recommend`), or when `autoupdate="true"` or the `sendOptimisticUpdates` runtime option forces it; when every linked Channel is offline it predicts the current state back instead, to revert the control [47].

### Profiles: transforms at the link seam

A Profile changes how a Channel and an Item talk. It is named on the link as `profile="<scope>:<id>"` with parameters from the same link configuration [4]. The framework ships profiles under the `system` scope; bindings contribute their own [4][6].

The interface splits by Channel kind. A `StateProfile` has four callbacks: command from Item, state update from Item, command from handler, state update from handler [25]. A `TriggerProfile` has one: a trigger event from the handler, which it turns into a state or command for the Item [26]. Both extend a common `Profile` interface, which adds the state-update-from-Item callback [24]. A `TimeSeriesProfile` variant carries timestamped batches through the same seam [30].

Three properties matter more than the method list.

1. **One instance per link, kept for the link's lifetime.** The interface documentation says a profile may hold transient state and the same instance is used for all traffic on the link [24]. The developer guide spells out that one Channel linked to several Items gets several instances [6]. Factories create them; the framework removes them when the link goes [29][30].
2. **A participant, not an observer.** A `ProfileCallback` can forward a command to the handler or send a command, update or time series back to the framework, and a `ProfileContext` supplies configuration, a scheduler and the accepted data and command types [27][28]. A trigger profile therefore synthesises commands without a rule.
3. **Typed and discoverable.** A `ProfileType` declares a label and the Item types it supports [4][6]; factories create instances for the type IDs they claim [29]. IDs are namespaced by scope, so third parties do not collide with `system` [6].

Resolution is ordered: the profile named on the link; otherwise a `ProfileAdvisor` suggestion for the Channel or Channel type and Item type; otherwise the framework default [30]. An unclaimed type logs a warning and falls back to a no-op profile [30]. With no profile named, an implicit one is chosen from Channel kind, Channel type and Item type: the default for state channels, and conversions such as trigger-to-string or raw-button-to-switch for trigger channels [4].

The built-ins show the range: `follow` forwards Item updates as commands to another Channel, `offset` shifts values one way and unshifts commands the other, `hysteresis` and `range` turn numbers into switch states, `timestamp-*` writes timestamps into DateTime Items, and `rawbutton`/`rawrocker` turn button events into commands [4]. A generic `transform:<service>` profile applies any transformation service with separate scripts for handler-to-Item, commands from the Item and state updates from the Item; a missing script or null return discards the value instead of passing it through [5].

Profiles were introduced in 2.4.0 (2018-12-17) [42][48]; 2.5.0 (2019-12-15) added player and rollershutter profiles and profile i18n [41]. I found no original design document; the assessment below is inferred.

### The semantic model

The semantic model is Group membership plus tags on Items, not a separate store [9]. A Location is a Group for a place and may contain sub-Locations, Equipment and Points. An Equipment is normally a Group for a device and may contain sub-Equipment and Points. A Point is any other Item, usually linked to a Channel. A Property is an extra tag on a Point saying what kind of point it is, for example Measurement with Temperature [9].

It is constrained: a Location has at most one direct Location parent, an Equipment at most one Location or Equipment parent, a Point at most one Location or Equipment parent [9]. The docs recommend it for physical layout only, suggest that a typical installation puts 60% to 80% of Items in it, and advise keeping cross-cutting Groups such as all lights outside [9].

Tags also come from the device model: a Thing type can carry one Equipment tag, a Channel type a Point and Property tag, and the Item inherits them on link [8][10]. The vocabulary is extended by core pull request, not by add-ons [10].

### Rules: one model, several engines

A rule has triggers, conditions and actions; it may have several of each, no conditions, and no triggers if it is only run explicitly [11]. Triggers cover Item commands, updates and changes, Group member events, time (cron, DateTime Item, time of day), Channel events, Thing status and start levels [11]. Conditions cover Item state, time, day, ephemeris and scripts; actions are commands, scripts and other modules [11].

The core rule engine holds modules, resolves their types and tracks one of four statuses (uninitialized, initializing, idle, running) plus a detail such as disabled, handler-missing or template-missing [34]. A trigger-fired rule is queued rather than run in parallel with itself; an explicitly invoked rule may overlap itself [11]. The built-in Item, Thing and Channel trigger handlers are event subscribers filtered by topic; the item command handler, for example, implements the event subscriber interface [11][46].

Rules DSL is the built-in text engine: Xbase-derived syntax, file-wide variables shared by all rules in a file, files or UI rules [12]. Rules load at start level 40 and the engine activates at 50; lower start levels cannot trigger because the engine is not running [11]. Other languages are automation add-ons supplying script actions and conditions to the same model: JavaScript Scripting (GraalJS, ECMAScript 2025 or later, openhab-js), JRuby, Python and Groovy [20][38]. Rule templates package pre-wired modules with configuration descriptions; an instantiated rule separates from its template [11][33].

### Persistence: Item-level and opt-in

Persistence stores Item states for restore-on-startup, charts and rules, configured per service in a `.persist` file or the UI, not both [13]. Predefined strategies are `everyChange`, `everyUpdate`, `restoreOnStartup` and `forecast`; anything else is cron [13]. `everyUpdate` fires even when the value did not change, which is how a polled source shows it is alive [7]; `restoreOnStartup` only fills Items whose state is UNDEF [13]. Since 5.1 there are no default strategies: every Item must name one, and the old `Default` section is unsupported [13]. A default service is still chosen for charts and rule extensions such as `persistedState` and `maximumSince` [13].

Services are called synchronously per store and must queue internally [35]. RRD4J is a fixed-size round-robin database that consolidates older samples, cannot answer every query precisely, and stores numeric types only [14]. MapDB keeps only the last value per Item, for restore without history [15]. The docs warn that restoring all Items can trigger unwanted rules because values are stale [13].

### Add-ons and the marketplace

Add-ons are OSGi bundles grouped into features, installed from the UI, `addons.cfg` by category, the console (`feature:list`, `openhab:addons install`) or a jar in the add-ons folder [16]. The add-on id is the feature name without the `openhab-binding-` prefix [16]. The index lists bindings, system integrations, automation, persistence, transformation, voice and UI; a link count on 2026-12-01 found 429 distinct binding pages [20].

The Community Marketplace is the forum's Add-on Marketplace category: the core service fetches that Discourse category and turns topics into add-ons [36]. It is split into bundles, UI widgets, rule templates, block libraries and transformations [21]. A bundle entry puts its compatible openHAB range in the title, as `[4.0.0.0;5.0.0.0)`, with tags such as `binding`, `published` or `beta`; the body links a jar or a release [23]. The installer downloads it, caches it under user data and installs it into the OSGi runtime [37].

Governance is a ruleset, not a control: entries must be FOSS with available source under an OSI licence (EPL preferred), must not need a licence key, must not be trialware, must not compete with an official add-on except as a marked beta with a PR link, and must not run hidden background work or exfiltrate data [22]. The entry format I inspected carries no capability or permission declaration of its own [23].

Configuration splits the same way. Things, Items and Links created via UI or REST live in JsonDB tables with five backups and a short write delay; file-configured objects are not stored there, and JsonDB is read once at startup, so manual edits need a restart [17].

## What it means for Totem

**Adapters.** A binding is an adapter with a manifest, a factory and a handler lifecycle [7][44]. A bridge is the same mechanism one level up, with ordering that Totem's supervisor needs: children never start before the parent and stop before it [7]. The Thing status model is a contract, not decoration; COMMUNICATION_ERROR, BRIDGE_OFFLINE and GONE imply different user actions [2]. Totem's adapter API needs an equivalent health event with a machine-readable reason.

**Flows.** A Link is a flow with exactly one route and an optional inline transform [1][31]. Profiles prove transforms belong at the seam: a Hue binding should not know about offsets, and a UI should not have to correct a sensor [4][6]. They also show the limit of putting the transform on the link: composition needs an intermediate Item, because there is one profile slot per link. That turns plumbing into a Thing that appears in the UI, can be tagged, persisted and used in rules. Totem can keep the shorthand while making the transform a node with its own path.

**Events.** This is the largest divergence. A binding's state update is not posted to the bus by itself; it is offered to the links on that Channel, and each linked Item produces the event [30]. With no link there is no Item event, so nothing to record, chart or react to. Thing status changes and Channel triggers are posted regardless, because rules and clients subscribe directly [11][18]. openHAB has an event bus, but registries hold Things, Items and Links, and Item state is the hub. Principle 3 inverts that: a reading should exist even when no flow consumes it. openHAB's status and trigger events show what that looks like, and its event WebSocket shows clients consuming a raw stream without Items [18]. REST clients can subscribe to the same event topics [19].

**Things.** A Channel is close to a Totem schema: kind, accepted type, tags, event options and a default autoupdate policy [8]. What openHAB fixes is the value model (fourteen Item types) and the semantic vocabulary in core [3][9][10]. Totem's "a thing is the set of schemas it speaks" is the right generalisation, while openHAB's tag propagation is worth copying in spirit: an adapter declares roles on its endpoints and a linked thing inherits them, without the core knowing what a light is [8][10].

| Property | openHAB profile | Totem transform adapter (recommended) |
| --- | --- | --- |
| Identity | None; keyed by the link's UID | A path and stable id |
| Composition | One per link; stack via an intermediate Item | Chain transform to transform |
| Direction | Four callbacks, asymmetric by method | Declared input and output schemas |
| State | Allowed, per link instance | Per instance, owned by the route |
| Discovery | ProfileType, scoped id, supported Item types | Manifest, versioned id, schema compatibility |
| Observability | Logs only; the Item event looks ordinary | Applied/dropped events or an attached record |
| Permissions | In-process code, timeout only | Grants and sandbox capabilities |
| Lifecycle | Created and removed with the link | Created and removed with the route |
| Scope | Channel to Item only | Any adapter seam |
| Configuration | The link's configuration blob | A versioned config schema |

## Design implications

1. **Make a transform an adapter with a path, lifetime and observable state.** A profile cannot be routed to, reused, granted, observed or stacked, because its identity is the link [6][31]. Give each transform a path under its flow, with input and output schemas, and desugar the link shorthand into "source route → transform → sink route". Keep one instance per route, allowed to remember the last event or threshold crossing [6][24], removed with the route [30], and emit what it did: a debounce opening or a clamp is a fact worth seeing.

2. **Declare direction and reject incompatible wiring at flow creation.** A profile's four callbacks are direction-specific [25], and the script transform has three independently optional scripts where a missing one silently discards data [5]. Validate input schema against output schema when a route is created and refuse it rather than drop values later. A deliberate filter should be its own adapter that emits a `dropped` event with a reason.

3. **Do not insert implicit transforms.** With no profile named, openHAB picks one from Channel kind, Channel type and Item type, including trigger-to-string and raw-button conversions [4]. The user sees a working link, not the conversion. A manifest may recommend a transform, but the recommendation should appear in the flow graph as a node the user can see and remove.

4. **Carry units in the payload, not mutable metadata.** openHAB lets an Item override its unit, and that unit is what persistence stores; the docs warn that changing it can corrupt history because no conversion is applied [45]. Put a canonical unit on the event, keep display preferences in the UI adapter, and never rewrite stored values when the preference changes.

5. **Treat optimistic state as a declared policy, not a second writer.** `autoupdate` is a good idea with a sharp edge: the binding declares veto, default or recommend [8]; the framework usually answers with a prediction, but in the fallback cases where no Channel will report, or when `autoupdate="true"` or `sendOptimisticUpdates` forces it, it posts a state update that re-enters the link graph [47]. Totem's request/confirmation model already separates intent from fact; a client wanting optimism should get a `predicted` flag in its own view, not an event that looks like a device report.

6. **Make storage declare interest and retention; ship no default strategy.** openHAB removed default strategies in 5.1, so every Item names its own [13], and services are called synchronously and must queue [35]. RRD4J's fixed archives and numeric-only limit [14] and MapDB's last-value design [15] show retention is a property of the store. A storage adapter should subscribe to a path or schema pattern, own retention, and answer history queries as request events; removing it leaves a real-time system, as principle 8 says.

7. **Keep the rule model and script engines out of the core.** openHAB's triggers are bus subscribers [46], conditions and actions are typed modules, and the JS engine is an add-on supplying script actions and conditions [11][32][38]. A Totem rule should be a flow: a trigger is a route, a condition a filter adapter, an action a request event. A script engine compiles a script into those pieces; templates are flow templates with a config schema [33].

8. **Put semantic roles in an adapter, not the core.** openHAB's vocabulary is small and its propagation from Thing type to Channel type to Item is a good pattern [8][10], but Location, Equipment, Point and Property are home-domain words. Principle 6 keeps them out. Ship a home-semantics adapter that defines the role schemas and a resolver, and let other domains bring their own.

9. **Make marketplace trust technical.** openHAB's marketplace is a forum category read by the add-on service [36], entries are topics with a version range in the title [23], and the rules are prose about free software, licence keys and forks [22]. Keep a social discovery layer if wanted, but the artifact should be an adapter manifest with grants, a compatibility range against core and schema versions, and a signature. A forum post cannot be the enforcement point.

## Open questions

1. **Is a Link a primitive or a shorthand?** openHAB makes the link the only path and gives it the profile slot [1][31]. Totem can (a) add a link primitive, (b) desugar a link into a one-route flow, or (c) keep a link keyword that produces a flow. I recommend (b) with (c)'s spelling: one wiring model, a short form for the common case. Cost: "link" leaves the vocabulary.

2. **Closed value types or open schemas?** openHAB's fourteen Item types give every UI, rule and service a fixed vocabulary, at the price of view conversions and a type system that cannot grow [3]. Options: (a) schemas only, core knows bytes and JSON; (b) a small encoding set in core (number with dimension, string, boolean, enum, time, binary); (c) a standard schema library adapter. I recommend (c): the core stays generic and adapters share versioned encodings. This fixes what every UI and agent sees.

3. **Where does the home vocabulary live?** openHAB puts Location, Equipment, Point and Property in core and extends them by PR [9][10]. Options: (a) copy that, (b) generic tags in core plus a home-semantics adapter, (c) no vocabulary. I recommend (b): it preserves principle 6 and still gives the agent a stable ontology, at the cost of a default adapter.

4. **How does the marketplace admit adapters?** openHAB has prose rules and no capability declarations in entries [22][23]. Options: (a) central review of every adapter, (b) signed manifests with grants and compatibility ranges, (c) both, with review for a curated official tier. I recommend (c) long term and (b) first: grants and signatures automate; review does not.

5. **Who owns a thing's state when several adapters can write it?** openHAB fans a command to every linked Channel and lets any binding update the Item, and autoupdate writes the state when no Channel will [8][30][47]. Totem's request/confirmation model implies an owner. Options: (a) one owning adapter per thing path, others send requests; (b) last-write-wins; (c) time-bounded leases claimed by events. I recommend (a), with ownership in the manifest and conflicts answered as `request.rejected`.

6. **Canonical or source units in events?** openHAB stores the Item's unit and uses it for persistence, making display part of history [45]. Options: (a) normalise to canonical SI at the edge, (b) preserve the source unit, (c) both. I recommend (a) plus a display unit in the UI adapter, so history and agents compare values without a unit table, at the cost of the device's original unit in the raw record.

## Sources

1. https://www.openhab.org/docs/concepts/
2. https://www.openhab.org/docs/concepts/things.html
3. https://www.openhab.org/docs/concepts/items.html
4. https://www.openhab.org/docs/configuration/items.html
5. https://www.openhab.org/docs/configuration/transformations.html
6. https://www.openhab.org/docs/developer/transformations.html
7. https://www.openhab.org/docs/developer/bindings/
8. https://www.openhab.org/docs/developer/bindings/thing-xml
9. https://www.openhab.org/docs/tutorial/model.html
10. https://www.openhab.org/docs/developer/bindings/semantic-tags.html
11. https://www.openhab.org/docs/concepts/rules.html
12. https://www.openhab.org/docs/configuration/rules-dsl.html
13. https://www.openhab.org/docs/configuration/persistence.html
14. https://www.openhab.org/addons/persistence/rrd4j/
15. https://www.openhab.org/addons/persistence/mapdb/
16. https://www.openhab.org/docs/configuration/addons.html
17. https://www.openhab.org/docs/administration/jsondb.html
18. https://www.openhab.org/docs/configuration/websocket.html
19. https://www.openhab.org/docs/configuration/restdocs.html
20. https://www.openhab.org/addons/
21. https://community.openhab.org/c/marketplace/69
22. https://community.openhab.org/t/about-the-add-on-marketplace-category/123408
23. https://community.openhab.org/t/133353
24. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.thing/src/main/java/org/openhab/core/thing/profiles/Profile.java
25. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.thing/src/main/java/org/openhab/core/thing/profiles/StateProfile.java
26. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.thing/src/main/java/org/openhab/core/thing/profiles/TriggerProfile.java
27. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.thing/src/main/java/org/openhab/core/thing/profiles/ProfileContext.java
28. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.thing/src/main/java/org/openhab/core/thing/profiles/ProfileCallback.java
29. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.thing/src/main/java/org/openhab/core/thing/profiles/ProfileFactory.java
30. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.thing/src/main/java/org/openhab/core/thing/internal/CommunicationManager.java
31. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.thing/src/main/java/org/openhab/core/thing/link/ItemChannelLink.java
32. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.automation/src/main/java/org/openhab/core/automation/Rule.java
33. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.automation/src/main/java/org/openhab/core/automation/template/RuleTemplate.java
34. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.automation/src/main/java/org/openhab/core/automation/internal/RuleEngineImpl.java
35. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.persistence/src/main/java/org/openhab/core/persistence/PersistenceService.java
36. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.addon.marketplace/src/main/java/org/openhab/core/addon/marketplace/internal/community/CommunityMarketplaceAddonService.java
37. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.addon.marketplace/src/main/java/org/openhab/core/addon/marketplace/MarketplaceBundleInstaller.java
38. https://www.openhab.org/addons/automation/jsscripting/
39. https://www.openhab.org/download/
40. https://github.com/openhab/openhab-distro/releases/tag/5.0.0
41. https://github.com/openhab/openhab-distro/releases/tag/2.5.0
42. https://github.com/openhab/openhab-distro/releases/tag/2.4.0
43. https://raw.githubusercontent.com/openhab/openhab-core/main/LICENSE
44. https://raw.githubusercontent.com/openhab/openhab-addons/main/bundles/org.openhab.binding.hue/src/main/resources/OH-INF/addon/addon.xml
45. https://www.openhab.org/docs/concepts/units-of-measurement.html
46. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.automation/src/main/java/org/openhab/core/automation/internal/module/handler/ItemCommandTriggerHandler.java
47. https://raw.githubusercontent.com/openhab/openhab-core/main/bundles/org.openhab.core.thing/src/main/java/org/openhab/core/thing/internal/AutoUpdateManager.java
48. https://www.openhab.org/blog/2018-12-17-openhab-2-4-release.html
