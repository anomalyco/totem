# Zabbix as prior art for "aggregate everything"

## Summary

- Zabbix is a C server with an optional proxy tier and optional agents, backed by a relational database. The server polls and traps values, evaluates triggers and sends alerts; proxies collect and preprocess data but do not evaluate triggers, process events or send alerts [1][2][4].
- Its data model is host → item → trigger → action. A host owns typed items, an item produces timestamped values, a trigger is an expression over item history, and an action turns trigger events into notifications or remote commands [1][8][15][19].
- Two mechanisms carry most of the reuse: templates, which package items, triggers, graphs, dashboards, discovery rules and web scenarios for many hosts, and low-level discovery, where a rule returns a JSON array and prototypes instantiate the items, triggers and graphs for each discovered entity [22][24][25].
- Push and pull are both first-class and share one data model: passive checks are collector-initiated requests, active checks are agent-initiated uploads, and any script can push values into a trapper item with the sender utility [6][7][31].
- Zabbix has been AGPLv3 since 7.0 (GPLv2 through 6.4) and licences its documentation separately from its code, so Totem can study the architecture but must not copy code or documentation [32][33].

## How it works

The current documentation set is 8.0 (checked 2026-12-01) [1].

### Components and data flow

| Component | Role | Detail that matters |
| --- | --- | --- |
| Server | Central collector, trigger evaluator, alert sender | Holds a configuration cache that refreshes every 10 seconds by default [2] |
| Proxy | Collects on behalf of the server at a remote site | Buffers locally, needs its own database, cannot evaluate triggers or send alerts [3][4] |
| Agent | Runs on the monitored target | Passive, active, or both; the original agent is C, agent 2 is Go and plugin-extensible [1][6] |
| Frontend | PHP web interface and the JSON-RPC API | The API ships as part of the frontend [1][27] |
| Database | Configuration plus collected data | Required by server and proxy; the proxy must not share the server's database [1][4] |

Data flow is one-directional at the edge: agents and proxies report to the server, and only the server evaluates and acts [2][4]. A proxy keeps a local buffer so a broken link does not lose data, with the buffer duration set in its configuration [4]. Proxies can be active (they connect to the server) or passive (the server connects to them) [3]. Configuration reaches them incrementally: only entities whose revision changed are sent, with a full sync on restart or after a failed update, every 10 seconds by default [5]. Zabbix therefore treats configuration as data that converges rather than as a deployment artefact.

### The item is the unit of collection

An item is one measurement on one host. It carries a type, a key of up to 2,048 characters that must be unique within the host, a value type, an update interval, a preprocessing pipeline, and separate history and trend retention [8]. Value types are unsigned integer, float, character, log, text, binary (dependent items only) and JSON [8]. The item types overview lists twenty-one types, from Zabbix agent and SNMP through HTTP agent, script, browser and telemetry query [10]. Item keys encode the check and its arguments in a type-specific syntax, so an item is mostly a type plus a string [8][10].

Items are not a general thing model. The type is a closed list, and the documentation states which tier can execute which type; the proxy support table enumerates every item type separately [4][10]. A new kind of source is therefore usually a change to the product rather than a deployment. The documented escape hatches are user parameters, external and script items, and agent 2 loadable modules [10].

A dependent item collects nothing. It takes its master item's value and extracts a part of it through preprocessing; master and dependent items must be on the same host, and dependencies can chain [11]. This is Zabbix's fan-out: one poll produces many metrics, each with its own value type and retention.

### Active and passive checks

A passive check is a request. The server or proxy opens a TCP connection, sends the item key and a timeout, the agent returns a value, and the connection closes [7].

An active check reverses the direction. The agent first asks the server or proxy for the list of items and remote commands it should run, then collects and sends values on its own schedule [6][7]. Since 6.4 the active agent receives an incremental configuration sync every five seconds by default instead of a full copy every two minutes [7]. A heartbeat and a redirect message let the server move an agent to another proxy [7].

Push is not limited to agents. A trapper item accepts values from the sender utility, which is the supported way for a long-running script to write into Zabbix [31]. Triggers reference items by host and key, not by transport [16], so the collection method is invisible above the item. That is the same property Totem principle 5 asks for, achieved by keeping the transport below the data model rather than by abstracting it in the flow layer.

### Preprocessing

Every value passes through an ordered preprocessing pipeline before storage. The pipeline runs on the server, or on the proxy when the host is monitored by a proxy [12]. Values enter as strings and are converted to the item's value type at the end [12]. A step that fails makes the item unsupported unless that step has custom error handling which discards the value or substitutes one [12].

The catalogue includes regular expressions, replace and trim, JSONPath and XPath, CSV and XML to JSON, SNMP value formatting, multipliers, change per second, boolean/octal/hex conversion, JavaScript, range and regex validation, error checks, discard-unchanged and Prometheus parsing [12]. Some steps are stateful: change and discard-unchanged need the previous value, which a preprocessing manager holds and resets on restart [12]. The pipeline is a small transformation language embedded in the product, and it is where Zabbix hides much of the per-source knowledge that Totem would put in an adapter.

### Triggers, problems and events

A trigger is a logical expression over item history, for example an average over five minutes compared to a user macro [16]. Functions take a time period or a count of values and can be shifted into the past; if no data exists for the period, the trigger becomes unsupported [16]. Evaluation uses an in-memory value cache, falling back to the database only for values the cache does not hold [26].

A true expression creates a problem. A false expression resolves it, optionally only when a separate recovery expression is also true, which is how hysteresis is expressed [15]. Severity is a six-level enum from not classified to disaster [18]. A trigger can generate one event per problem or one per evaluation, can allow manual closing, carries tags, and can depend on other triggers so that a dependent problem is not evaluated or notified while its parent is in problem state [15][17].

Values and events are separate stores. Values live in history; events live in the event log; a problem is a trigger state with a lifecycle of acknowledgement, comment, severity change, suppression and closure [1][15][20]. This separation is the part Totem's event-first model should copy most literally.

### Actions

Actions are the reaction layer and are split by event source: trigger, service, discovery, autoregistration and internal events [19]. A trigger action has conditions (host, host group, template, tag, trigger, event name, severity, time period, whether the problem is suppressed), a calculation mode (and/or/custom expression), and operations [20]. Operations are send-message or execute-remote-command, with escalation steps whose duration runs from 60 seconds to one week; separate recovery and update operations exist, and escalation can be paused for suppressed problems [21].

Actions are the closest thing Zabbix has to a flow, and they are deliberately narrow: the output vocabulary is notifications and pre-registered commands, not arbitrary adapter calls [21]. That narrowness is a limit, not a model to copy wholesale.

### Templates

A template is a named set of items, triggers, graphs, dashboards, low-level discovery rules and web scenarios that is linked to hosts [22]. Linking adds all entities to the host; editing the template propagates to every linked host [22]. Templates can link other templates, so a host can inherit a tree of them [23]. Templates plus host groups are how Zabbix scales configuration from one host to a fleet, and host groups double as the permission boundary [1][20].

### Low-level discovery

Low-level discovery (LLD) is how Zabbix learns what exists. A discovery rule runs an item or script that returns a JSON array of objects, each describing one entity with {#MACRO} keys; prototypes then create one item, trigger and graph per object [24]. Macros are substituted into item keys, so identity is data-driven [25]. The rule has filters, overrides and its own preprocessing [24]. It can create hosts as well as items, and discovery rules can nest [24].

Discovery also has a lifecycle. A discovered entity that stops appearing can be disabled or deleted after a configurable delay; manually disabled entities are not re-enabled by rediscovery, and a deleted entity takes its history with it [24]. The documentation warns against immediate deletion for exactly that reason [24]. Discovery rule history itself is not preserved [24].

### History, trends and housekeeping

Zabbix stores two granularities. History keeps each value; trends keep the hourly minimum, maximum, average and count for numeric items [13]. Retention is per item, with "do not store" as an option; the API object defaults to 31 days of history and 365 days of trends [8][9]. History can be kept from one hour to 25 years and trends from one day to 25 years [8]. If history is set to zero, dependent items and inventory still update, but trigger functions are not evaluated, because trigger evaluation reads history [13].

The housekeeper deletes expired data. It runs hourly by default, and a global setting can override per-item periods [14]. Trend data is accumulated in a cache and flushed when the first value of a new hour arrives, when five minutes or less of the hour remain, or when the server stops [13]. With ClickHouse or Elasticsearch the housekeeper does not delete data at all; retention moves to the external store [14]. Retention is therefore already partly a property of the storage backend, even though Zabbix's default implementation keeps it in the core database.

### Views: API, MCP and streaming

The API is JSON-RPC 2.0 over HTTP, posted to a single frontend endpoint, with methods grouped by object and authorised by an API token or session; permissions follow the user's role and user groups [27]. It is a full configuration and history API, not a read-only view [27].

Zabbix ships an MCP server as a separate process. It is stateless, forwards the caller's API token on every request, exposes a fixed list of read tools (hosts, items, triggers, problems, history) and write tools for problems and maintenance, and can require user approval through MCP form elicitation before a write; approvals last five minutes [28]. Tool access is controlled by allow and deny lists, and history queries are capped at seven days [28][29]. The MCP server is not the API and not the core: it is a separate gateway over the API with narrower permissions, and every write lands in Zabbix's audit log [28].

Connectors stream item values or events to an external HTTP receiver, filtered by tags and value type, with configurable retries and concurrency [30]. Zabbix therefore already has an outbound event path; it is configured as a separate feature rather than being the primitive.

### Licence

Zabbix was GPLv2 or later through 6.4 and has been AGPLv3 from 7.0; the repository's COPYING file is AGPL-3.0-only [32][33]. The documentation is explicitly not under the GPL and has its own restrictive terms [32]. AGPLv3 adds a network-use clause on top of GPLv3, so running a modified version as a service carries source-distribution obligations [32]. For Totem the consequence is the one already in the principles: architecture study only, no copied code, and no copied documentation text [32][33].

## What it means for Totem

| Zabbix | Totem equivalent | What transfers | What does not |
| --- | --- | --- | --- |
| Server | Core event stream plus aggregator adapters | Central ordering and configuration convergence | A server that owns configuration, evaluation, storage and UI |
| Proxy | Edge deployment of adapters plus a forwarding transport | Local buffering, one outbound connection, remote sites | Proxy as a privileged component type |
| Agent | A local adapter exposing the host's things | Push/pull symmetry and local collection | A fixed agent binary per operating system |
| Host | A thing, with child things | Ownership and grouping | Host as the only addressable unit |
| Item | An adapter output: a named, typed parameter with a sampling policy | Typed values, interval, preprocessing and retention hint | Item type as a closed enum in the core |
| Item key | An adapter-defined output name plus parameters | Human-readable, stable identity | A global string namespace with per-host uniqueness |
| Trigger | A flow condition node with windowed state | Expressions, recovery and hysteresis, severity | A trigger table evaluated by the core |
| Action | A flow from a condition event to output adapters | Conditions, escalation, recovery and update operations | A fixed output vocabulary |
| Template | An adapter bundle plus flow templates | Packaging and propagation | A template tied to a host |
| Low-level discovery | An adapter discovery protocol plus thing prototypes | Discovery data, prototype expansion, lost-resource lifecycle | Creating database rows as the discovery mechanism |
| Preprocessing | Adapter output mapping and flow transforms | Ordered transforms and an explicit error policy | A large transform language in the core |
| History and trends | Storage adapter policy | Raw versus aggregate split, per-binding retention | Core-owned retention tables |
| Housekeeper | A storage adapter retention job | Bounded retention, delegation to external stores | A core process that deletes rows |
| API | The one core API | Schema-first, versioned, one endpoint | JSON-RPC as the only shape |
| MCP | A client over the API and event stream | Stateless gateway, token passthrough, approvals, audit | Embedding tools in the core |

Three things are worth taking. First, the shape of a sample. Zabbix shows that a useful value envelope is small and boring: owner, key, timestamp, type, value and a health state. Everything else — how it was collected, how it was transformed, how long it is kept — hangs off that envelope as metadata [8][12]. Totem's event schema should be at least this disciplined, because every later feature (flows, history, agent queries, dashboards) reads that envelope.

Second, the separation of collection from evaluation. A proxy can collect and preprocess but cannot evaluate or notify, which is exactly the split an edge deployment needs [4]. Totem gets this for free if evaluation lives in a flow engine adapter and collection lives in source adapters, but only if the flow engine can run anywhere and subscribe to the same event stream.

Third, the lifecycle discipline around discovery. Zabbix treats discovery as a state machine with enable, disable and delete timings plus manual overrides, not as a one-shot import [24]. Totem's adapters will discover things continuously — a bridge sees lights join and leave, a bank feed sees accounts appear — so the same lifecycle is needed, with identity stable enough that a rename is not a new thing.

What should not transfer is the monolith. In Zabbix the server is the configuration store, the evaluator, the notifier and the owner of the schema, and the frontend is part of the server package [1][2]. Principles 8, 9 and 11 each push part of that apart. Zabbix is therefore a better model for the left half of Totem (aggregate) than for the right half (control and agency). Its control surface is thin: remote commands are pre-registered scripts executed on a host, not arbitrary outputs [21]. That is precisely the gap principle 7 names, and Totem should not mistake Zabbix's alerting model for a flow model.

One more contrast matters. Zabbix's generality stops at the item type: the data envelope is general, but the way data is acquired is enumerated in the product [10]. Totem's bet is the opposite — keep the envelope and move the enumeration into adapter manifests. The acceptance test is whether a new source can be added without touching the core, the API schema, the CLI or the UI. Zabbix fails that test by design; Totem should use it as the test for the adapter contract.

## Design implications

1. **Freeze the sample event before writing any adapter.** Require a thing or adapter identity, an output name, `observed_at`, `ingested_at`, a value type (at least number, string, boolean, bytes, JSON), a quality or health field, and a correlation ID. Zabbix's item envelope is the evidence that this is enough for aggregation, alerting and graphing [8][9].

2. **Make discovery a lifecycle protocol, not an import.** Adapters emit `thing.added`, `thing.updated` and `thing.lost` with a stable, adapter-scoped natural key and a parent reference for stacking. Give lost things a disable delay and a longer delete delay, keep manual overrides sticky, and never delete history as a side effect of discovery. That is the LLD lifecycle generalised [24].

3. **Put push and pull behind one adapter capability.** Let an adapter declare `subscribe`, `poll` or both; let a scheduler adapter own cadence and timeouts. Flows should never see the difference, as triggers in Zabbix never see whether a value came from an active check, a passive check or a trapper [7][31].

4. **Model derivation as flows, not as a type.** A "dependent item" in Zabbix is a value extracted from a master value on the same host [11]. In Totem that is a flow with a `source_event_id`, which also allows derivation across adapters and across hosts — something Zabbix's same-host restriction forbids.

5. **Keep windowed condition state in the flow engine adapter.** Triggers need averages, counts, time shifts and previous values over windows [16]. Zabbix keeps a value cache so this does not hit the database on every evaluation [26]. Totem should give the flow engine a state store it can back with any storage adapter, so the core stays stateless and a restart forces an explicit decision about replay.

6. **Standardise condition lifecycle events and keep incidents out of the core.** Emit `condition.opened`, `condition.updated` and `condition.closed` with severity, tags and a subject reference; let an incident adapter own acknowledgement, suppression and manual closure. Zabbix's problem lifecycle is the schema to borrow [15][18], but its problem table should stay in an adapter, per principle 8.

7. **Give retention to the storage adapter and define a small query contract.** The core should carry timestamps and at most a coarse retention class; the adapter decides raw versus aggregate, how long each is kept, and how it answers history queries. Zabbix's housekeeper already delegates deletion to ClickHouse or Elasticsearch, which shows that retention is a storage concern [14].

8. **Bound every queue and make adapter health an event stream.** Declare a per-source buffer, a drop or coalesce policy, and the health events produced when either happens (`adapter.lag`, `adapter.dropped`, `adapter.reconnecting`, `adapter.unsupported`). Zabbix's proxy throttling uses 80/60/20 per cent hysteresis to protect its history cache [4]; Totem needs the same idea per adapter, but as observable events rather than a mode.

9. **Ship MCP, CLI and UI as clients over the one API.** Zabbix's MCP server is a separate stateless process that forwards the caller's token, enforces tool allow and deny lists, and can require approval before writes [28]. That is a working template for Totem principle 9 and principle 11, including the warning: tool output can contain untrusted text from monitored systems [28].

10. **Package reusable configuration as bundles.** A Totem bundle should combine adapter manifests, flow templates, discovery prototypes and dashboards, versioned and signed, installable without a "host" concept. Zabbix templates prove the value of packaging and propagation [22][23]; they also show the cost of binding the package to a host.

11. **Treat the licence as a hard boundary.** Write every adapter from scratch, keep Zabbix documentation out of the repository, and note AGPLv3 in the prior-art file so a future contributor does not paste a snippet [32][33].

## Open questions

1. **Does an event carry a retention class?** Options: (a) no, retention is entirely a storage adapter binding; (b) a coarse class such as ephemeral, operational or audit in the envelope, with the storage adapter free to ignore it. I recommend (b): it lets an agent reason about what may still exist without the core owning policy, but it does add a policy-shaped field to the core schema.

2. **Where does flow state live?** Options: (a) inside each flow engine adapter; (b) a generic state adapter the flow engine uses; (c) in the core. I recommend (b): it keeps the core stateless, lets state be backed by the same storage adapters as events, and makes "no storage" an explicit configuration rather than a hidden assumption.

3. **Thing identity.** Options: (a) adapter-supplied natural key only; (b) core-generated UUID only; (c) both, with the natural key used for idempotent discovery and the UUID for references that must survive an adapter restack. I recommend (c). Zabbix's host-plus-item-key identity is readable but tied to mutable names [8]; a bare UUID is robust but unreadable to an operator.

4. **Is "problem" or "incident" a core noun?** Options: (a) a core table like Zabbix's problem store; (b) an adapter-owned projection over condition events; (c) a standard event family with no owner. I recommend (b) with the schema from (c): acknowledgement and suppression are policy, and policy belongs in an adapter, but the event names must be stable enough for any client to render.

5. **How much of the item model belongs in an adapter manifest?** At minimum an adapter should declare output names, value types, units, sampling hints and health semantics. Open: whether it can declare dynamic outputs for things it has not discovered yet, or whether those are only announced at runtime. The first is easier for agents to plan against; the second matches how bridges actually behave.

6. **What is the default storage posture?** Principle 8 permits a default storage adapter with rolling retention. Open: the default period, whether aggregates are part of the storage contract, and whether "no storage" is a supported first-run mode. I recommend a default with seven days of raw events and no aggregates, plus an explicit no-storage mode that warns about lost history rather than silently degrading.

## Sources

1. https://www.zabbix.com/documentation/current/en/manual/introduction/features
2. https://www.zabbix.com/documentation/current/en/manual/concepts/server
3. https://www.zabbix.com/documentation/current/en/manual/concepts/proxy
4. https://www.zabbix.com/documentation/current/en/manual/concepts/proxy/distributed_monitoring
5. https://www.zabbix.com/documentation/current/en/manual/concepts/proxy/sync
6. https://www.zabbix.com/documentation/current/en/manual/concepts/agent
7. https://www.zabbix.com/documentation/current/en/manual/concepts/agent/active_passive_protocol
8. https://www.zabbix.com/documentation/current/en/manual/config/items/item
9. https://www.zabbix.com/documentation/current/en/manual/api/reference/item/object
10. https://www.zabbix.com/documentation/current/en/manual/config/items/itemtypes
11. https://www.zabbix.com/documentation/current/en/manual/config/items/itemtypes/dependent_items
12. https://www.zabbix.com/documentation/current/en/manual/config/items/preprocessing
13. https://www.zabbix.com/documentation/current/en/manual/config/items/history_and_trends
14. https://www.zabbix.com/documentation/current/en/manual/web_interface/frontend_sections/administration/housekeeping
15. https://www.zabbix.com/documentation/current/en/manual/config/triggers/trigger
16. https://www.zabbix.com/documentation/current/en/manual/config/triggers/expression
17. https://www.zabbix.com/documentation/current/en/manual/config/triggers/best_practices/dependencies
18. https://www.zabbix.com/documentation/current/en/manual/api/reference/trigger/object
19. https://www.zabbix.com/documentation/current/en/manual/config/notifications/action
20. https://www.zabbix.com/documentation/current/en/manual/config/notifications/action/conditions
21. https://www.zabbix.com/documentation/current/en/manual/config/notifications/action/operation
22. https://www.zabbix.com/documentation/current/en/manual/config/templates
23. https://www.zabbix.com/documentation/current/en/manual/config/templates/nesting
24. https://www.zabbix.com/documentation/current/en/manual/discovery/low_level_discovery
25. https://www.zabbix.com/documentation/current/en/manual/discovery/low_level_discovery/item_prototypes
26. https://www.zabbix.com/documentation/current/en/manual/config/items/value_cache
27. https://www.zabbix.com/documentation/current/en/manual/api
28. https://www.zabbix.com/documentation/current/en/manual/concepts/mcp_server
29. https://www.zabbix.com/documentation/current/en/manual/concepts/mcp_server/tools
30. https://www.zabbix.com/documentation/current/en/manual/config/export/streaming
31. https://www.zabbix.com/documentation/current/en/manual/concepts/sender
32. https://www.zabbix.com/license
33. https://github.com/zabbix/zabbix
