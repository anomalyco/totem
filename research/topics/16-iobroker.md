# ioBroker: adapters, instances, objects, states, and the ack flag

## Summary

- ioBroker is one js-controller per host plus adapters that run as instance processes; every value an adapter publishes or reads as a state passes through the controller's two databases, one for objects and one for states [1][2].
- An adapter is an npm package with an `io-package.json` manifest; an instance is a configured copy of it with its own `<adapter>.<n>.` subtree, normally its own process, and its own entry in the object tree [2][4][8][9].
- The object tree has a fixed vocabulary of object types (`state`, `channel`, `device`, `enum`, `instance`, `host`, …) and a fixed role list; device-class conventions such as `light.switch` live in the same schema document [4][7].
- `ack` is one bit on a state: `false` means "this is a command", `true` means "this is what the device reports". Command and fact share one path and one value slot, so the latest write always wins [5][7].
- That bit prevents feedback loops, but it carries no request identity, correlation, deadline or failure signal, and nothing documented in the core retries or rejects an unconfirmed command [5][12].

## How it works

### One controller, many processes

The js-controller is the core of every installation; exactly one runs on each host. The stable npm release on 2026-12-01 was 7.2.5, with an 8.0.0 beta line in progress [19][20]. It is written in TypeScript and has four jobs: start, stop and restart instances; manage the two databases; route all communication between instances; and report when an instance dies, memory runs low or an update is available [2]. Each adapter instance runs in its own Node.js process and talks only to the controller. Adapters never communicate directly with each other, and everything exchanged between them goes through the two databases [1].

Compact mode is the documented exception: an instance can share a process with others to save memory, provided it releases every timer, subscription and socket on unload [8][23].

An adapter is an npm package with a defined structure: `package.json`, `io-package.json`, `main.js` and, for current adapters, `admin/jsonConfig.json` [9]. The manifest carries the operating mode, the configuration defaults, the configuration UI type, translations, dependencies, and lists of objects that are created once per system or once per instance [8]. An instance is configured in the admin UI, which writes to that instance's object; the process is then started with that configuration.

An instance's life is four callbacks: `ready` (read configuration, connect, create objects), `stateChange` (someone wrote a subscribed value, usually a command), `message` (another instance sent a request), and `unload` (stop timers, close connections, call back) [9]. How it is started is fixed by `common.mode`: `daemon` (always running, restarted on exit), `schedule` (CRON), `once` (started on every change of the instance object, not restarted afterwards), `subscribe` (started when `system.adapter.<adapter>.<n>.alive` becomes true), `extension` (loaded by a web instance), or `none` [7][8].

Three states carry instance health. `info.connection` is the adapter's own report of whether the device is connected; the admin colours the instance green when it is and yellow when it is not, and red means the instance is not running [8][26]. `system.adapter.<adapter>.<n>.alive` says whether the instance is running and is what the controller uses for `subscribe` mode [7][27]. `system.adapter.<adapter>.<n>.connected` says whether the instance has responded within the last 30 seconds [27]. Reporting `info.connection` is a convention rather than a requirement [8].

### Instances and namespaces

An installed adapter is not yet running; an instance is created for it, and only that instance is operational [2]. Most adapters allow several instances: the docs use `hm-rpc.0` for the radio interface and `hm-rpc.1` for the wired one [2]. The instance object is `system.adapter.<adapter>.<n>` and holds `common.host` (which host starts it), `common.enabled`, `common.mode` and the `native` configuration block [7][8].

Everything an adapter creates lies inside `<adapter>.<n>.` [4]. IDs are dot-separated, hierarchical, at most 240 bytes, and restricted in character set [4][7]. Besides adapter namespaces there are fixed ones: `system.` for the system itself, `system.adapter.` for adapter and instance configuration, `system.host.` for hosts, `system.user.` and `system.group.` for users and groups, `enum.` for categories, `alias.` for aliases, `scripts.js.` for scripts, and `0_userdata.0.` as space for objects that belong to no adapter [4].

The instance namespace is also the identity: routes, scripts, dashboards and grants all refer to the string. There is no separate stable id behind it (see below). `common.tier`, an integer 1 to 3, is the instance's start order, 1 first and 3 last [7]. It exists because adapters can depend on other adapters being up, and the controller otherwise starts them in arbitrary order.

### Objects and states are two databases

Objects describe what something is and rarely change; states hold the value and change constantly. They live in separate databases, have separate lifecycles and are configured separately [3][4]. An object of type `state` must exist for every state; deleting the object removes the state, while deleting only the value leaves the object [4][5].

Each database can be file-backed, JSONL or Redis. JSONL has been the default since js-controller 4, and the usual large installation keeps states in Redis and objects in JSONL [4]. The internal databases speak the Redis protocol even when file-backed, which is why Redis appears in logs on systems without Redis [14]. The documented objects default port is 9001 [13]; the current states package defaults to 9000 [18].

Neither database stores history. They keep only the current value, so a data point does not know what it was yesterday; recording is opt-in per data point through `common.custom` on the object and is done by separate adapters such as `history`, `influxdb` or `sql`, so the current-value and history databases can disagree [4][5]. The js-controller repository already splits these backends into separate packages behind a common base [15], which is the closest ioBroker gets to a swappable storage adapter.

Adapters never open a database; they use `@iobroker/adapter-core`, which talks to the controller, so an adapter does not know whether data is in a file or Redis, or whether the controller is local or in a multihost setup [3]. Writes to another adapter's namespace are a first-class API (`setForeignState`), not a violation [16]; ownership is enforced only by ACLs and by `protectedNative` for secrets [8].

### The object tree and its vocabulary

Every object has `_id`, `type`, `common` and `native`. `common` is ioBroker's view (name, type, unit, role, read/write, range), `native` is the connected system's view, which ioBroker does not interpret [4]. The separation is why a visualisation widget can handle a Homematic data point and a Zigbee data point the same way [4].

The permitted types are a closed list: `state`, `channel`, `device`, `folder`, `enum`, `adapter`, `instance`, `host`, `user`, `group`, `script`, `meta`, `config`, `chart`, `schedule` and `design` [7]. There is no mandatory hierarchy: some adapters create device and channel levels, others only states in folders [4]. A state's `common.role` says what the value means (`switch`, `level.dimmer`, `value.temperature`, `indicator.connected`, and so on) and is drawn from a fixed list maintained in the project [7][22].

The same schema document goes further and defines device classes: channel roles such as `light.switch`, `light.dimmer`, `blind`, `thermo`, `sensor.door`, `media.tv` and `phone`, each with required and optional child states, units and ranges [7]. Those are conventions rather than validation, but they are part of the core's published contract, and the repository requires valid roles and discourages the generic `state` [22].

Grouping is a separate tree. `enum.rooms` and `enum.functions` are objects holding a `common.members` array of IDs; custom categories are allowed, and visualisations, voice control and the JavaScript adapter's selector syntax all read them [11]. A device is therefore in two trees at once: its adapter's namespace for identity, and an enum for meaning.

Objects created by an adapter belong to it; manual edits are overwritten when the instance next starts, which is why aliases exist for stable names and `0_userdata.0` for user-created objects [4]. Names are the identity, so replacing a device changes its ID; every reference to the old ID must then be updated, or the alias repointed [10].

### The ack flag

A state is a value plus metadata [5][7]:

| Field | Meaning |
| --- | --- |
| `val` | the value; complex types are JSON-serialised |
| `ack` | `false` = command, `true` = confirmed state |
| `ts` | when the value was last written, in ms |
| `lc` | when the value last actually changed, in ms |
| `from` | adapter instance that wrote it |
| `user` | user who wrote it, if a user context was passed |
| `c` | comment supplied by the writer |
| `q` | quality code: general bad, no connection, substitute values, device error |
| `expire` | seconds after which the value disappears |

`setState` takes `ack` as an optional boolean, and it defaults to `false`, so the naive call writes a command [7]. The documented loop is: a script or UI writes the value with `ack: false`; the adapter sees the write, sends the command to the device; the device confirms; the adapter writes the same data point again with `ack: true` [5]. The docs' rule of thumb is "listen for feedback, send commands" [5], and the repository's best practice is that final values are written with `ack: true` and normally ignored in `stateChange` handlers, while `ack: false` values are commands [23].

Without that discipline the loop closes: the script switches, the device acknowledges, the acknowledgement triggers the script again [5][6]. The admin UI highlights unacknowledged values, and one that stays so signals a command that never reached the device [5]. Writing "feedback" by hand in the object editor is called a way to trick the system into believing a state that does not exist [5].

Two details make the bit weaker than it looks. First, `ack` travels with the value on the same path: a command overwrites the last confirmed value while in flight, so a consumer that reads `val` without checking `ack` reads a wish as a fact. Second, every write is published to subscribers and `lc` only advances when `val` differs, so same-value and ack-only writes still reach every subscriber, which must filter on `ack` itself [17][5]. There is no request id, cause, deadline or rejection event on this path; the only provenance fields are `from` (which instance wrote), `user` and `c` (free text) [7].

`q` is a second quality channel with documented bit codes for substitute values, disconnected devices and device errors [7]. It says "this value is not trustworthy"; it is not a request status.

### The second channel: message boxes

States are values that persist; tasks are not. For one-off instructions ioBroker has a separate message box: an adapter declares `common.messagebox: true` in its manifest, and `sendTo(instance, command, payload, callback, { timeout })` delivers a transient point-to-point request [12]. The receiver implements `onMessage` and gets `command`, `message`, `from` and optionally a `callback` [12]. Sending messages is a separate permission from reading and writing objects, and a stopped instance has no message box at all, so messages to it are dropped [12].

The message box is ioBroker's request primitive, deliberately outside the state tree: nothing is stored or subscribed to, and an unanswered request simply times out for the caller [12]. It is the closest precedent for Totem's request events, with the weaknesses that follow: no retention, no audit trail, no third-party observation.

### Multihost

In a multihost installation the databases stay on one master; every other host runs its own js-controller and its own instances and connects to the master's databases over TCP [13]. Setup is `iobroker multihost enable` with a passphrase on the master and `iobroker multihost connect` on the slave, or `iobroker setup custom` when the hosts are on different subnets and automatic discovery does not work [13]. Configuration is then central: the slave's own admin UI is no longer accessible, and instances are placed on hosts through the adapter or instance tabs, which write `common.host` [13][7].

This is a shared-database design, not a federated one [13]. With Redis the master's `redis.conf` has to bind the LAN address and, from Redis 7, disable protected mode [13].

### The adapter repository

Two source lists live in the `ioBroker.repositories` repository: `sources-dist.json` for the latest (beta) channel and `sources-dist-stable.json` for stable, a subset pinned to a version [23]. The docs give the matching public indexes, `sources-dist.json` and `sources-dist-latest.json` on `download.iobroker.net` [21]. Entries are added by script and pull request, and a stable entry always names a version [23][22].

On 2026-12-01 the published indexes contained 709 adapters in the stable channel and 894 in the latest channel [24][25]. Counted from that index on the same date:

| Field | Distribution |
| --- | --- |
| `enabled` | true 604, false 75, absent 30 |
| `connectionType` | local 406, cloud 221, none 15, absent 67 |
| `dataSource` | poll 373, push 244, assumption 8, none 17, absent 67 |
| `tier` (start order) | 1: 24, 2: 261, 3: 285, absent 139 |
| licence | MIT 509, none declared 170, other 30 |

Inclusion is reviewed. A new adapter goes to latest first and needs an English `ioBroker.<name>` repository, a README linking the device or manufacturer, a licence, valid state roles, GitHub Actions tests that install and start it, an admin3 JSON configuration, an npm package, and the ioBroker organisation as npm co-owner so the project can maintain it if the author disappears [22][23]. Stable additionally requires a forum test thread with user feedback and, optionally, a discovery hook in the separate discovery adapter [22]. A pull-request check runs `@iobroker/repochecker` against every changed adapter, and a nightly job opens an issue when a latest version looks ready for stable [23].

The repository list is itself configuration in `system.config`, so a third party can run an alternative index without changing the core [7][21].

## What it means for Totem

### Adapters

ioBroker is strong evidence for Totem's first principle: its admin UI, visualisation, scripting engine, history recorders, protocol handlers and discovery are all adapters, installed and versioned the same way [1][22]. The controller is small in the same sense: process supervision, two key-value stores, routing and monitoring [2].

But the core is not neutral: object types, state roles, enums, `alias.0`, the `system.*` namespaces and the `0_userdata.0` exception are all core concepts with special behaviour [4][7][10]. The alias is the clearest case: the core mirrors reads and writes between an alias and its target, converts ranges and types, follows subscriptions and, since js-controller 3.0, can join separate read and write data points behind one alias [10]. That is an adapter's job implemented as a core feature, and it is exactly what Totem's principles 1, 2 and 6 rule out.

Composition is also weaker than Totem's. ioBroker has no child-adapter concept: one instance is one process that may create a bridge object and a hundred light objects under its own namespace, and a second bridge is a second instance, not a child [2][4]. Dependencies between adapters are expressed only as a coarse global start order in `common.tier` [7]. Totem's "a Philips adapter owns a bridge adapter, which owns one adapter per light" needs both a parent-child lifecycle and per-child grants that ioBroker has no equivalent for.

### Flows

Wiring lives outside the core. Adapters subscribe to their own states by pattern (`subscribeStates`) and to other adapters' states through a separate API (`subscribeForeignStates`), and the automation engine is an adapter: JavaScript carries Blockly, rules and TypeScript, while Node-RED and scenes are others [6][16]. There is no data-defined flow graph: a flow is code inside whichever logic adapter the user chose, which the platform cannot see, validate or audit.

The message box is the only request-shaped primitive, and it is transient and point-to-point [12]. It confirms Totem's direction — requests differ from state — and shows the cost of keeping them outside the event stream: no record, no third-party observation, and silent loss when the receiver is down.

### Events: what the ack bit gets right, and what it cannot say

The ack bit is a good idea executed at the wrong granularity. As a discipline it forces every adapter to have two distinct paths — "someone wants this" and "the device says this" — and it kills the most common automation bug, the confirmation triggering the command again [5][6]. It costs one bit, works with a last-value store, and gives the UI a way to show pending commands [5].

As an event model it fails in five specific ways:

1. **No identity.** A command is a value at a path. Two consecutive commands to the same path are indistinguishable, and a confirmation can only be matched by path and value, not by which command it answers [7].
2. **No separation of state and intent.** The command overwrites the confirmed value in the same slot, so the system's "current state" is a mixture of facts and wishes, and any consumer that forgets to check `ack` is wrong [5][7].
3. **No failure.** There is no timeout, no rejection and no retry in the documented core; an unconfirmed command stays `ack: false` and is described as a symptom for the user to notice [5]. `q` can express a bad value but is not a request status [7].
4. **No intermediate states.** "Accepted", "in progress", "partially applied" and "device unreachable" have nowhere to go except the free-text `c` field or a separate state [7].
5. **No ordering or causality.** `from`, `user` and `c` are the only provenance, and they are set by the writer, not the bus [7]. Every subscriber receives every write, including same-value and ack-only writes, and must filter for itself [17].

Totem's request/confirmation pair with a correlation id and deadline fixes 1, 3 and 4 directly, and propagating state only from confirmation events fixes 2. Fix 5 needs the causality envelope that the primitives draft already specifies, and the ack experience is the argument for keeping it mandatory rather than optional.

### Things

ioBroker's thing is a `state` object at a path, with metadata in `common` and the device's own fields in `native` [4]. That is close to Totem's "thing is a set of schemas" but not the same: the path is the identity, so replacing hardware breaks every reference, which is precisely why the alias mechanism exists [10]. The role vocabulary is the closest thing to a schema contract, but it is a string from a central list plus conventions in a document, not a versioned payload shape with a validator [7].

The fixed types also mean a car, an LLM or a bank feed must be forced into `device`/`channel`/`state` with invented roles; the schema document already needs special sections for lights, blinds and phones [7]. Totem's principle 6 answers that pressure directly.

## Design implications

1. **Never let a request write retained state.** Current state is updated only by confirmation events; a request event is a separate schema with its own path or its own type. If an ioBroker bridge must accept `ack: false` writes, the overwrite stays inside the bridge and is translated at once into a request event [5][7].
2. **Put correlation and a deadline on every request, and make failure an event.** `request.rejected` with `no_route`, `denied`, `timeout` and `unconfirmed` covers what ioBroker leaves to a permanently false `ack` [5][12]. Do not reuse one bit for four different failures.
3. **Keep a current-value view, but derive it.** ioBroker shows why one is needed — dashboards read `val` directly — and why deriving it matters: that `val` can be a command. Retained schemas in bus memory, fed only by confirmed events, give the same read speed without the conflation [5][7].
4. **Make alias a transform adapter, not a core feature.** Stable ids already solve the device-replacement problem the alias was invented for; a transform adapter with routes covers the unit, range and read/write-split cases that ioBroker built into its controller [10].
5. **Publish device conventions as schemas, not as core types.** ioBroker's `light.switch`, `blind` and `phone` tables are a useful catalogue; in Totem they belong in adapter manifests and a schema registry, never in core source [7].
6. **Express start order as a dependency, not a tier.** A manifest field naming the adapters a child needs is finer than `common.tier` and survives composition, where a parent and its children need deterministic order but a global 1-2-3 does not fit [7].
7. **Treat the registry as a separate service with a manifest gate.** The useful parts are the latest/stable split with a pinned version, the manifest check on every pull request, the nightly ready-for-stable issue, and retired adapters kept visible with `enabled: false` [23][24]. Totem should add signing and a capability-diff gate, which ioBroker does not have.
8. **Do not share a database across hosts.** ioBroker's multihost keeps both databases on one master and has every other host connect to them over the network, with the master's Redis exposed to the LAN [13][14]. The federation adapter in the primitives draft keeps each node's bus local and is the design to build.
9. **Keep push/pull as catalogue metadata only.** ioBroker records `dataSource: poll | push | assumption` per adapter and shows it in the admin UI [22][24]. That is useful for a human choosing an adapter; it must never reach a flow, which is Totem principle 5.

## Open questions

1. **Does Totem need an ack-compatible bridge at all?** The cheapest source of real devices is Home Assistant, MQTT and ioBroker installations, and an ioBroker bridge would have to accept `ack: false` writes. Options: translate at the boundary (a request event out, a state event only on `ack: true`), or expose ioBroker states verbatim under a bridge path (simple, but imports the conflation). Recommend translation at the boundary, with the raw values still readable for debugging.
2. **Retained by default, or opt-in?** ioBroker retains every state; the primitives draft makes retention a schema flag. Retaining everything costs memory for high-rate streams; retaining nothing forces every client to replay. Recommend retained by default for low-rate state schemas and opt-out for streams.
3. **Is "unconfirmed" a distinct failure from "timeout"?** A device can accept a command and never report. ioBroker's `q` codes cover disconnected and error, not this case [7]. Recommend an explicit `unconfirmed` only when the adapter can distinguish it, otherwise `timeout`.
4. **Registry governance.** ioBroker requires the project organisation to co-own every npm package so it can take over abandoned adapters [23]. Totem needs an equivalent succession rule before third-party adapters are accepted. Recommend scoped package names plus a maintainer-of-last-resort role, decided before the first external adapter.
5. **Migration path.** Importing an ioBroker objects and states dump would bootstrap hundreds of real devices, but mapping free-form roles to versioned schemas is lossy, and the dump has no history of commands versus facts. Recommend a read-only bridge over the live API first, and treat bulk import as a separate, later feature.
6. **Unverified, and left out of the claims above:** how often adapters set `ack: true` optimistically; how widely `q` is used; and whether the English docs (translated from German, last changed September 2026) match every current behaviour. The counts and versions are a 2026-12-01 snapshot and will drift.

## Sources

1. ioBroker docs, System structure: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/basics/architecture.md
2. ioBroker docs, Controller and adapter: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/basics/adapter.md
3. ioBroker docs, The js-controller from a development perspective: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/dev/controller.md
4. ioBroker docs, Objects: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/basics/objects.md
5. ioBroker docs, States and data points: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/basics/states.md
6. ioBroker docs, Logic and automation: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/logic/README.md
7. ioBroker docs, Object schema: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/dev/objectsschema.md
8. ioBroker docs, The file io-package.json: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/dev/iopackage.md
9. ioBroker docs, Develop your own adapter: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/dev/adapterdev.md
10. ioBroker docs, Alias: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/basics/alias.md
11. ioBroker docs, Categories and lists: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/basics/enums.md
12. ioBroker docs, Messages between instances: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/dev/messagebox.md
13. ioBroker docs, Multihost: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/config/multihost.md
14. ioBroker docs, The Redis database for ioBroker: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/config/redis.md
15. ioBroker.js-controller repository: https://github.com/ioBroker/ioBroker.js-controller
16. ioBroker.js-controller, adapter API source: https://github.com/ioBroker/ioBroker.js-controller/blob/master/packages/adapter/src/lib/adapter/adapter.ts
17. ioBroker.js-controller, states write script: https://github.com/ioBroker/ioBroker.js-controller/blob/master/packages/db-states-redis/src/lib/states/setStateScript.ts
18. ioBroker.js-controller, JSONL states package index: https://github.com/ioBroker/ioBroker.js-controller/blob/master/packages/db-states-jsonl/src/index.ts
19. ioBroker.js-controller, controller package manifest: https://github.com/ioBroker/ioBroker.js-controller/blob/master/packages/controller/package.json
20. npm registry, iobroker.js-controller: https://registry.npmjs.org/iobroker.js-controller
21. ioBroker docs, What is a repository?: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/basics/repositories.md
22. ioBroker docs, Publishing an adapter: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/dev/adapterpublish.md
23. ioBroker.repositories README: https://github.com/ioBroker/ioBroker.repositories
24. Stable adapter index (2026-12-01): https://download.iobroker.net/sources-dist.json
25. Latest adapter index (2026-12-01): https://download.iobroker.net/sources-dist-latest.json
26. ioBroker docs, Troubleshooting: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/trouble/search.md
27. ioBroker docs, Performance monitoring: https://github.com/ioBroker/ioBroker.docs/blob/master/docs/en/trouble/monitoring.md
