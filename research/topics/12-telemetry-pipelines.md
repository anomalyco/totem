# Telemetry pipeline plugin models

## Summary

- Telegraf, Vector, the OpenTelemetry Collector and Fluent Bit all move data from many sources through optional processing to many sinks, and all four encode direction into the plugin type: input/output, source/sink, receiver/exporter, input/output [1][2][8][13][19].
- Only the Collector has a first-class component at both ends of a pipeline: a connector is an exporter in one pipeline and a receiver in another, and may change the signal type it carries [13][14]. It is the closest prior art to "any adapter can be input or output".
- Vector comes closest on wiring: every consumer names its producers in an `inputs` list, the graph is compiled and checked as a DAG at boot, and transforms can emit on named output ports [8][9][10][11].
- Telegraf has no edge list at all. Routing is a side effect of per-plugin metric filters, and a device that both reports and accepts commands needs two separate plugins [3][5][6].
- Grafana is not a pipeline, but contributes two contracts worth stealing: capability flags in plugin metadata [26], and a hard separation between a source that returns frames [25] and the client that renders them [23][24].

All versions below were checked on 2026-12-01: Telegraf v1.40.4 [28], Vector v0.63.0 [29], OpenTelemetry Collector v0.166.0 [30], Fluent Bit v5.2.1 [31], Grafana 13.3.2 [32].

## How it works

### The shape they share

| | Telegraf | Vector | OTel Collector | Fluent Bit |
| --- | --- | --- | --- | --- |
| Plugin kinds | input, processor, aggregator, output [3] | source, transform, sink [8] | receiver, processor, exporter, connector, extension [16] | input, filter, output, plus processors [19][21] |
| Who declares an edge | nobody; metric filters on each plugin [3] | the consumer, via `inputs` [9] | the pipeline, as a list of component ids [13] | the output, via a `match` glob [20] |
| Payload unit | metric: measurement, tags, fields, time [4] | event, with log and metric subtypes [12] | pdata, one pipeline per signal [13][18] | MessagePack `[timestamp, map]` plus a tag [19] |
| Graph checked at load | no graph to check [3] | yes, DAG, cycles rejected [8] | yes, built and topologically sorted [17] | no; tag match evaluated at runtime [20] |
| Process model | one binary, compiled in [7] | one process [10] | one process [16] | one process, loaded with `dlopen` [19] |

The rest of this section takes each system in turn: the contract a plugin implements, and what that contract rules out.

### Telegraf

Telegraf divides plugins into exactly four types — input, output, processor and aggregator — and each type is a separate Go interface [1][2][3]. An input implements `Gather`, which the agent calls on an interval; a service input additionally implements `Start` and `Stop` and runs its own loop, which the docs describe as substantially more complicated and to be avoided unless a regular input cannot do the job [1][7]. An output implements `Connect`, `Write` and `Close`, and returning an error from `Write` fails the whole batch so Telegraf retries it [2][33]. Processors rewrite metrics in flight; aggregators hold metrics for a configured period and emit new aggregate metrics, one per measurement, field and tag combination [4].

Plugins register themselves into the registry for their type and ship a sample TOML configuration that doubles as their documentation [7]. There is no edge list. Every input's metrics pass through the processor chain, ordered by an optional `order` field, then through the aggregators, and every output draws from that shared flow, narrowed only by filters such as `namepass`, `tagpass` and `tagdrop` set on the individual plugin [3][4]. The docs present "metrics can be routed to different outputs using the metric name and tags" as exactly that: a filtering pattern on the outputs, not a declared graph [3].

That design is why a bidirectional device cannot be one Telegraf plugin. The runtime calls `Gather` on inputs and `Write` on outputs; one object cannot sit on both sides of that call. Telegraf's own answer is to ship the integration twice. `inputs.execd` and `outputs.execd` run external programs over stdio as two separate plugins [5][6], and the output one is explicitly fire-and-forget: metrics count as written once they reach the process's stdin pipe, errors in the external program do not trigger the retry mechanism, and the docs recommend a built-in output if delivery matters [6].

### Vector

Vector has three kinds — source, transform, sink — and one event model [8][12]. Every component has an id. Transforms and sinks declare `inputs`, an array of upstream ids that may contain wildcards; sources declare no inputs [9]. Configuration is checked at pipeline compile time when Vector boots, which rejects cycles and enforces the DAG; the running pipeline can be reloaded with SIGHUP, and an API allows observing and changing it at runtime [8].

Direction is still a type, but the contract exposes ports. A source builds a `Source` and reports a list of named outputs, and can declare whether it supports acknowledgements [10]. A transform declares both an input set and a list of output ports with their data types, plus whether it may be parallelised or nested inside another transform [11]. A sink declares its inputs [9]. So a transform can fan out on several named ports and fan in from several producers, but only transforms occupy the middle of the graph; sources and sinks are still told which end they are.

One exception in Vector's own configuration proves the rule. The memory enrichment table is configured with `inputs`, like a sink, and can also expose a `source_key` that other components list as an input, so one configured object both consumes and produces events [9]. Vector did not generalise its three kinds to allow that; it made the exception a table.

### OpenTelemetry Collector

The Collector has receivers, processors, exporters, connectors and extensions, all components with a `Start`/`Shutdown` lifecycle and a factory that creates them [16]. A receiver factory can implement `CreateTraces`, `CreateMetrics` and `CreateLogs`; whichever it does not implement returns `ErrSignalNotSupported` [15]. Capability is therefore declared per signal, not per component: one receiver type may handle three signals or one, and the pipeline only asks for the ones it supports.

Pipelines are lists of component ids, one pipeline per signal type, and the service builds a graph from them and starts components in reverse topological order [13][17]. A connector is the one kind that is both: it ends one pipeline as an exporter and starts another as a receiver, may consume and emit different signal types, must be used in both roles, and is validated against the pairs of signal types it supports [13][14]. The `count` connector is the canonical example — it consumes traces, metrics or logs and emits metrics — and a `router` connector passes the same signal through unchanged [13].

Pull is not a separate kind either. A scraping receiver polls an external system on an interval, converts the result into the internal pdata model, and feeds the same `next` consumer that a push receiver would [15][18]. That is the cleanest published statement of "push or pull must not matter": the poll is inside the receiver, and nothing downstream sees it.

Reload is the weak point. A configuration change or SIGHUP currently shuts down and rebuilds the entire service, losing in-flight processor state and draining exporter queues; partial reload exists behind an alpha feature gate, with the receiver and processor paths at beta [17]. Stability levels are declared per component and surface in discovery and warnings [16].

### Fluent Bit

Fluent Bit plugins are C shared objects loaded with `dlopen`. Input, filter and output each have their own struct and callback set: init/collect/exit for inputs, init/filter/exit for filters, init/flush/exit for outputs [19]. Records are MessagePack `[timestamp, map]` pairs, and every input attaches a tag [19].

Routing is by tag. An output declares a `match` glob, and data whose tag matches no output is deleted [20]. Filters are global and tag-matched; processors are attached to a single input or output instance, ignore tags, and run in that plugin's thread rather than the main thread [21]. The Go plugin path is output-only and built as a c-shared library [22], so direction is baked into the extension mechanism, not only into the interface.

### Grafana

Grafana has panel, data source and app plugins [23]. A data source is a query endpoint, optionally with a backend. Since Grafana 7.0 that backend runs as a subprocess speaking gRPC, which Grafana documents as isolation: a panic in the plugin does not panic the server, and the plugin can only reach the interfaces and arguments it is given [24].

The backend contract is a batch. One request carries several queries keyed by `RefID`, and the response maps each `RefID` to frames or to an error with an HTTP-like status [27]. Frames are a columnar view model: fields of equal length, one type per field [25]. A backend may also expose resources (arbitrary HTTP request/response), health checks, Prometheus metrics and streaming [24].

Capability is declared, not inferred. `plugin.json` carries booleans for `metrics`, `logs`, `tracing`, `alerting`, `annotations`, `streaming` and `backend`, and Grafana uses them to decide which editors and features a data source appears in [26]. Apps are bundles rather than endpoints: one app can include data sources, panels, dashboards, custom pages and nested plugins, enabled once per organisation [23].

## What it means for Totem

None of the four pipeline systems satisfies principle 4. Each has a direction-typed extension point and works around it differently: the Collector adds a connector that is explicitly both, Vector lets transforms sit in the middle and makes one table both, Telegraf ships the integration twice, and Fluent Bit ties direction to the plugin ABI. Totem's claim is stronger: the same adapter instance, exposing the same thing, can both emit and accept events. and the telemetry systems are still worth studying because they answer the four questions any port contract has to answer.

| Question | Their answer | What it implies for Totem |
| --- | --- | --- |
| Who initiates? | The runtime for polled inputs (`Gather`, scraping receivers), the remote for push inputs; downstream cannot tell [1][15][18] | Initiation is a property of a port, not a class of adapter |
| Who owns retry? | The output: Telegraf retries a failed batch [33], while its execd output cannot retry at all [6] | The flow edge owns delivery, not either endpoint |
| What is the payload? | Fixed by the system: one metric type, a log/metric union, or three signals [4][12][13] | One envelope plus a port-declared body schema |
| How is the graph expressed? | Implicit filters, consumer-side input lists, pipeline lists, or tag globs [3][9][13][20] | A first-class flow record, checked as a DAG |
| What happens to unrouted data? | Fluent Bit deletes it [20] | It stays an event, marked unrouted |

**Adapters.** A port model provides what all four type systems approximate. An adapter instance declares zero or more input ports and zero or more output ports, each with a name, a body schema, a delivery class and a stability level. A bulb adapter has a `state` output and a `command` input; a bank feed has only `transactions`; an LLM has `completion` out and `prompt` in. The same code path serves all three, which is what principle 1 asks for, and no adapter needs a `kind` field.

**Things and stacking.** Principle 2 maps onto ports without a special case: a bridge adapter owns one child adapter per thing and wires each child's ports to its own, so the parent's port list is the union of its children's. That is the shape of Vector's named outputs and the Collector's component ids, except that the parent owns the children instead of the pipeline owning everything. Grafana's nested apps are the packaging precedent: one installable unit containing several components, enabled in one step [23].

**Flows.** Vector's consumer-side `inputs` list is the cheapest correct wiring model: fan-in is just a longer list, and a typo is a compile error rather than a silent no-op [9]. Totem needs flows to be records rather than fields inside one adapter's config, because agents will create and inspect them (principle 10), but each edge can still be expressed the same way and validated as a DAG at load. Telegraf is the counter-example worth keeping in mind: without edge records you cannot answer "what feeds this?" from configuration alone, only by replaying every plugin's filters [3].

**Events.** Vector and the Collector both fix a small set of payload types — a log/metric split in Vector, one signal per pipeline in the Collector — and Vector is explicit that it chose subtypes for interoperability rather than purity [12]. Totem should not bake telemetry types into the core, because principle 6 says a light and a car are the same kind of thing. The workable middle is an envelope with an opaque body and an optional schema declared on the port, so the graph can be type-checked where schemas exist and stay permissive where they do not.

**Push and pull.** All four hide the difference behind one contract, and the Collector's scraper is the model to copy: the interval, timeout and conversion live inside the adapter, and the next consumer only sees events [15][18]. The useful addition is that scrape health is itself telemetry, so a failing poll becomes an event instead of a silence.

**Aggregation and control.** Principle 7 puts aggregation first, and that is exactly what these systems are good at. None of the four pipeline systems can send a command to a device; the nearest thing anywhere here is Grafana's resource endpoint, which the docs list as a way for a plugin to "send a command to a device" [24]. A command is not a metric with the arrow reversed: it has a target, an outcome and a latency, and the event worth keeping is the result. That gap is where Totem's second and third stages live, and none of these codebases gives a ready answer.

**Silent drops.** Fluent Bit's rule that unmatched data is deleted [20] is the clearest conflict with principle 3. A telemetry pipeline may drop because a tag matched nothing; Totem cannot, because the light turning on is worth knowing about even when no flow consumes it. Unrouted events have to remain in the stream, marked as unrouted, or the core stops being an event stream and becomes a router with logging.

## Design implications

1. **Put ports in the adapter manifest, not a plugin kind.** Each port declares name, direction, body schema, delivery class and stability. There is no `Input` trait and no `Output` trait; there is one adapter trait that returns its ports.
2. **Give a bidirectional adapter two ports, not a flag.** `state` out and `command` in on the same instance, sharing one connection and one credential. Telegraf needed two plugins for this; Totem needs two ports on one adapter.
3. **Make flows first-class records and validate them as a DAG at load.** Reject cycles and unknown port ids when the config is compiled, as Vector does [8], rather than discovering them on the first event. Keep the consumer-side edge list as the storage form so fan-in stays cheap.
4. **Treat polling as a port mode.** `mode = poll` on an input port, with interval, jitter, timeout and backoff owned by the runtime. The adapter implements one read; the Collector's scraper helper is the precedent [18].
5. **Put the buffer on the edge, with a declared delivery class.** `at_most_once` or `at_least_once` per edge, a bounded queue, and a dead-letter event. Telegraf's built-in outputs retry a failed batch [33]; its execd output cannot, and the docs say so [6]. That difference should be a property of the flow, not a surprise in an adapter's README.
6. **Emit health as events.** Grafana exposes a health check per data source [24], and every Collector component has a lifecycle the service can observe [16]. Totem should publish `adapter.health` with status, last success and last error, so an agent can act on it and a dashboard is just another subscriber.
7. **Declare capabilities for discovery, not for rendering.** Grafana's capability booleans let a client decide what a source can do before using it [26]. For an agent-first system the equivalent is machine-readable `provides`/`accepts` with schema hashes, so an agent wires by capability rather than by adapter name.
8. **Carry a stability level per port.** The Collector's alpha/beta/stable levels per component and signal [16] are the right granularity. Warn when a flow targets an alpha port; let a stable flow depend only on stable ports.
9. **Record the isolation tier in the manifest.** In-process for built-ins that ship with the core; out-of-process behind one wire protocol for anything holding third-party credentials or foreign code. Grafana's subprocess and gRPC model is the reference implementation of that boundary [24].
10. **Never drop an unrouted event.** Mark it and keep it. If volume is a problem, that is a retention decision for a storage adapter (principle 8), not a routing decision.
11. **Do not build an aggregator type.** Aggregation is a stateful adapter with a window, wired like anything else. Telegraf's separate aggregator interface with its own `period`, `delay` and `grace` settings [3][4] is a fourth kind to maintain for one behaviour.
12. **Keep clients as projections.** Grafana's frames are a good view model and a bad core model: columnar, type-checked, and shaped for rendering [25]. Totem clients should project events into whatever their surface needs and never define the event schema.

## Open questions

- **How are edges stored: consumer-side lists, first-class flow records, or both?** Vector uses consumer-side lists [9]; Telegraf has neither [3]. Totem wants inspectable, agent-authored flows. Recommendation: a flow record is the source of truth, and each adapter's resolved input list is generated from it so the runtime can keep Vector's cheap fan-in.
- **Can one adapter expose many things, or must every thing be its own adapter?** A bridge with twenty lights is one connection and twenty things. Recommendation: allow both, with the parent adapter owning child adapters and addressing them by a path, as principle 2 already implies. The cost is that port names become paths, and the graph has to understand ownership.
- **Typed bodies or opaque?** A typed union makes the graph checkable and the core device-specific [12]; an opaque body keeps the core general and pushes errors to runtime. Recommendation: opaque by default, optional schema per port, and a warning rather than a hard error when a flow joins mismatched schemas.
- **Does Totem need a command event distinct from a state event?** None of these systems has one, and none of them has an outbound action to a device [3][13]. Home automation is not. This is a product decision: either commands are ordinary events on an input port (simple, no new primitive) or they get a distinct envelope with a correlation id and an outcome (more useful to agents, one more concept in the core). I lean towards ordinary events plus a correlation id.
- **Is a disk buffer storage?** Principle 8 says nothing is stored unless a storage adapter is installed. A memory buffer is clearly runtime; a disk-backed queue is durable state. Recommendation: memory buffers are runtime, disk buffers require a storage adapter, and the default install ships one with rolling retention.
- **Should Totem adopt OTel pdata as the body schema for telemetry adapters, or map it?** Adopting it buys immediate interoperability with every OTel exporter and costs the generality principle 6 asks for. Recommendation: map pdata at the adapter boundary and keep Totem's own envelope.
- **Can agents create and rewire flows at runtime?** Vector exposes an API for live topology changes [8]; the Collector does not, and pays for it with a full restart on reload [17]. Principle 10 argues for yes, with permissions and an audit trail. That needs a decision on whether a flow edit is itself an event that other flows can observe.

## Sources

1. https://github.com/influxdata/telegraf/blob/master/input.go
2. https://github.com/influxdata/telegraf/blob/master/output.go
3. https://github.com/influxdata/telegraf/blob/master/docs/CONFIGURATION.md
4. https://github.com/influxdata/telegraf/blob/master/docs/AGGREGATORS_AND_PROCESSORS.md
5. https://github.com/influxdata/telegraf/blob/master/plugins/inputs/execd/README.md
6. https://github.com/influxdata/telegraf/blob/master/plugins/outputs/execd/README.md
7. https://github.com/influxdata/telegraf/blob/master/docs/INPUTS.md
8. https://github.com/vectordotdev/vector/blob/master/website/content/en/docs/architecture/pipeline-model.md
9. https://github.com/vectordotdev/vector/blob/master/website/content/en/docs/reference/configuration/_index.md
10. https://github.com/vectordotdev/vector/blob/master/src/config/source.rs
11. https://github.com/vectordotdev/vector/blob/master/src/config/transform.rs
12. https://github.com/vectordotdev/vector/blob/master/website/content/en/docs/architecture/data-model/_index.md
13. https://github.com/open-telemetry/opentelemetry-collector/blob/main/connector/README.md
14. https://github.com/open-telemetry/opentelemetry-collector/blob/main/connector/connector.go
15. https://github.com/open-telemetry/opentelemetry-collector/blob/main/receiver/receiver.go
16. https://github.com/open-telemetry/opentelemetry-collector/blob/main/component/component.go
17. https://github.com/open-telemetry/opentelemetry-collector/blob/main/docs/internal-architecture.md
18. https://github.com/open-telemetry/opentelemetry-collector/blob/main/docs/scraping-receivers.md
19. https://github.com/fluent/fluent-bit-docs/blob/master/development/developer-guide.md
20. https://github.com/fluent/fluent-bit-docs/blob/master/pipeline/router.md
21. https://github.com/fluent/fluent-bit-docs/blob/master/pipeline/processors.md
22. https://github.com/fluent/fluent-bit-docs/blob/master/development/golang-output-plugins.md
23. https://github.com/grafana/plugin-tools/blob/main/docusaurus/docs/key-concepts/plugin-types-usage.md
24. https://github.com/grafana/plugin-tools/blob/main/docusaurus/docs/key-concepts/backend-plugins/index.md
25. https://github.com/grafana/plugin-tools/blob/main/docusaurus/docs/key-concepts/data-frames.md
26. https://github.com/grafana/plugin-tools/blob/main/docusaurus/docs/reference/metadata.md
27. https://github.com/grafana/grafana-plugin-sdk-go/blob/main/backend/data.go
28. https://github.com/influxdata/telegraf/releases
29. https://github.com/vectordotdev/vector/releases
30. https://github.com/open-telemetry/opentelemetry-collector/releases
31. https://github.com/fluent/fluent-bit/releases
32. https://github.com/grafana/grafana/releases
33. https://github.com/influxdata/telegraf/blob/master/docs/OUTPUTS.md
