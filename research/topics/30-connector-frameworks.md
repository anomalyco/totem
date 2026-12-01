# Connector frameworks from data engineering

## Summary

- Six connector families answer the same four questions — how to describe
  configuration, how to enumerate what is available, how records move, and who
  owns the cursor — but each pushes a different amount into the framework.
- Kafka Connect has the cleanest three-layer split: a connector moves between a
  system and a record, a converter turns records into bytes plus schema, and a
  single-message transform edits one record in flight [2][4][5]. Its source API is
  a poll loop, so push sources are adapted into pull [2].
- Debezium shows what a change event should look like (before, after, source,
  operation, timestamp) and that one capture engine can run under Kafka Connect,
  standalone with a sink, or embedded [9][10][11].
- Airbyte and Singer make discovery and state first-class: a catalog describes
  what exists, a configured catalog says what to sync, and per-stream state is a
  black box that only the source interprets [14][16].
- Camel and Redpanda Connect show the composition end: URI-addressed endpoints
  with consumer and producer roles, Kamelets that package a route template as a
  reusable endpoint, and acknowledgements that hide push from pull [20][23][36].

## How it works

### Kafka Connect: connector, converter, transform

In the Kafka 4.4 documentation, a Kafka Connect deployment is a set of worker
processes running connector instances. A connector is a logical job that splits
its work into tasks; the tasks do the copying and are distributed across workers
[1][2]. Connectors come in two flavours: source connectors import from another
system, sink connectors export to one [2]. Standalone mode runs everything in one
process. Distributed mode coordinates workers through the same group protocol as
consumers and stores connector configurations, offsets and statuses in Kafka
topics [1][3]. Tasks themselves store no state; the framework keeps that
bookkeeping in Kafka [4].

The record contract is deliberately narrow. A source task's `poll()` returns a
list of records and is called repeatedly on a dedicated thread. A sink task's
`put()` receives a batch and does not have to have written it before returning,
while `flush()` must push outstanding data and block until the destination
acknowledges it [2]. Each record carries a source partition and a source offset,
and the framework commits those offsets periodically rather than per record [2].
The commit happens after the records have been sent, which gives at-least-once
delivery and permits duplicates when a worker dies between the send and the
commit [6].

Three seams sit around that record:

- The **converter** translates between the Connect internal data format (a value
  plus a schema) and bytes on the topic. Converters are independent of connectors,
  so the same Avro converter can serve a JDBC source and an HDFS sink [4].
- The **single message transform** edits individual records: after a source
  produces them and before they reach Kafka, or after they leave Kafka and before
  a sink receives them [5].
- The **connector** owns the conversation with the external system, including a
  configuration definition that Connect uses to validate the connector before it
  runs [2].

Errors default to fail-fast: `errors.tolerance` is `none`, retries are off, and
error details are neither logged nor parked unless configured. Raising tolerance
lets a connector keep going; retries, error logging and a dead-letter-queue topic
are separate settings, and the queue receives the failed record with context
headers [3].

Exactly-once is an opt-in, cluster-wide mode rather than the default. KIP-618
adds a worker property `exactly.once.source.support` with the values `disabled`,
`preparing` and `enabled`, a per-connector `exactly.once.support` of
`requested` or `required`, and a `transaction.boundary` of `poll`, `connector`
or `interval`. Records and offsets are written in one Kafka transaction, and old
task generations are fenced [6]. Debezium documents the cost side: exactly-once
requires Kafka 3.3 or later, six of its source connectors are listed as
supporting it, and open Kafka transaction issues may affect the guarantee [7].

Schema Registry is a separate service, not part of the broker. It stores Avro,
JSON Schema and Protobuf schemas under subjects, gives every registered schema a
monotonically increasing id, embeds that id in each message, and checks
compatibility before accepting a new version [12]. Compatibility is a per-subject
policy: backward (the default), forward, full, and transitive variants checked
against all previous versions [13].

### Debezium: the change event

The Debezium documentation followed here is version 3.7, stable at the time of
writing. Debezium is a family of source connectors that use each database's own
change-data-capture mechanism, reading a binlog or a logical replication stream
instead of polling tables. It captures inserts, updates and deletes, including old
row state where the database provides it, without requiring a "last updated"
column [8][10].

The event shape is the part worth studying. A change event has `before` and
`after` row images, a `source` block describing where the change came from, an
`op` one-letter operation code, and `ts_ms` (with microsecond and nanosecond
variants). A snapshot read is an `op` of `r` [9]. Snapshots themselves are
configurable: an initial snapshot, ad-hoc incremental snapshots triggered through
a signal table or a Kafka signalling topic and chunked by primary-key range, and
blocking snapshots that pause streaming while they run [9].

Deployment is not tied to Kafka. The same connectors run inside Kafka Connect,
inside Debezium Server (a source connector plus a sink, with sinks for Kinesis,
Pub/Sub, Pulsar, Redis Streams, NATS, JDBC, Iceberg and others), or embedded in a
JVM application through the Debezium Engine [10][11]. Debezium Server's own
configuration shows the split clearly: a `debezium.source.*` block configures the
capture connector and a `debezium.sink.*` block chooses the destination, with
offsets written to a local file in the example [11].

### Airbyte: actors, catalog, state

The Airbyte Protocol splits the world into two actors, sources and destinations,
and describes the interactions between them [14]. A source implements `spec`,
`check`, `discover` and `read`; a destination implements `spec`, `check` and
`write` [14]. `spec` returns a JSON Schema for the connector's configuration,
which the platform renders as a form, so the configuration UI is generated from
the connector's own declaration [14].

`discover` returns a catalog: the streams the source can offer and their schemas.
`read` takes the configuration, a configured catalog and a state value, and emits
records and state messages [14]. The configured catalog is where stream selection
and sync mode live, so "what exists" and "what to sync" are different objects
[14][15]. Sync modes combine a source mode (incremental or full refresh) with a
destination mode (overwrite, append, append with de-duplication, or overwrite
with de-duplication) [15]. An incremental source reads records added since the
last sync, through a cursor field or through CDC where the source supports it,
and a first incremental sync is equivalent to a full refresh [15].

State is checkpointing, not data. It is split per stream (`STREAM`), shared
globally (`GLOBAL`), or kept as a legacy single blob, and its contents are a
black box: the source is its only producer and consumer, destinations must return
state messages in the order they received them, and the platform treats them as
opaque [14]. Sources are required to emit state regardless of sync mode, except
sources that do not support cursors, which is what makes syncs resumable [14].
The protocol is versioned independently of the platform; the version current at
the time of writing is 0.19.0, dated 2025-10-10 [14].

Transport is part of the protocol but not of the connector's logic. In legacy
mode records travel as JSON lines over stdout through the platform. In socket
mode they travel as Protobuf over Unix domain sockets directly from source to
destination, bypassing the orchestrator, which Airbyte claims is 4-10x faster [14].

### Singer: the smallest contract

A Singer tap takes a config file, an optional state file and an optional catalog,
and writes an ordered stream of SCHEMA, RECORD and STATE messages to stdout as one
JSON object per line. Logs go to stderr, and the exit code signals success [16].
The spec gives those three message types specific meaning and permits other types,
interpreted case-insensitively [16]. RECORD carries one stream name and one
record. SCHEMA carries a JSON Schema plus `key_properties` and optional
`bookmark_properties`. STATE carries an opaque value whose semantics are the
tap's [16].

State has the same shape as the value of a STATE message, so a tap can be
restarted by handing back the last state it wrote [16][17]. Singer recommends
per-stream bookmarks in a `bookmarks` object keyed by stream, holding a
replication-key value [17]. The discipline is strict: once state is written, no
data before it will be synced, so a tap must not advance state until it can no
longer fail; advancing it too late merely causes duplicates [17]. Discovery is a
mode (`--discover`) that prints the catalog instead of records [18].

The spec itself defines no transform layer, no schema registry and no delivery
policy. Those are left to the surrounding tool, which is why the contract is
small enough to implement in any language [16].

### Camel: components, endpoints, exchanges

Camel's runtime is the CamelContext, which holds routes and the components that
connect to systems. A route has exactly one input endpoint and zero or more output
endpoints. Processors transform and route messages and implement the enterprise
integration patterns, and components are the extension points [19]. A component
creates endpoints, and endpoints are addressed by URI, with behaviour configured
through URI parameters [20].

The message model is an Exchange: an inbound message plus an optional outbound
message or exception, which lets one abstraction carry one-way events and
request-reply calls [21]. That is a different bet from Kafka Connect. Camel does
not model a source and a sink as different kinds of plugin; it gives each endpoint
a consumer or producer role [20].

The catalogue is large: 379 non-core components in 304 artefacts for Camel
4.22.x, 13 of them deprecated [22]. Composition is first-class. A Kamelet is a
route template with a Kubernetes CRD specification, exposed through the Kamelet
component's endpoint semantics and published in a catalogue of source, sink and
action Kamelets [23][36]. Camel Kafka Connector then wraps all Camel components
as Kafka Connect connectors, so a component can be consumed by a different
connector framework entirely [24].

### Redpanda Connect (Benthos): pipeline components and acknowledgements

Redpanda Connect describes itself as a declarative connector framework built
from chained, stateless processing steps [25]. A pipeline is YAML with an input,
an optional buffer, a list of processors and an output; components are
hierarchical and can have child processors [27]. Mapping is first-class too:
Bloblang is a dedicated document-mapping language, available as a processor and
inside string interpolation [37]. It promises at-least-once
delivery without persisting messages in transit by attaching an `ack()` callback
to each batch: the output calls it on success or nack, and the input decides
whether to retry, propagate the nack or drop [26]. The documentation is explicit
about the limit: introducing external state into a pipeline can turn a retry into
a lost message [26].

Redpanda Connect runs one pipeline by default. In streams mode one process runs
many isolated streams, created from files or through a REST API that is off unless
`--bind-http` is set [28]. Extension has two tiers: compiled plugins built into the
Go binary, and dynamic plugins that run as separate processes and speak gRPC over
Unix sockets, which the docs describe as an Apache-2.0 licensed feature [29]. Some
components are commercial: enterprise connectors are blocked without a licence,
and the community binary cannot run them [30].

The project was Benthos, acquired by Redpanda on 30 May 2024 and renamed Redpanda
Connect; the launch material claimed 220+ connectors [31]. The Benthos
repository's licence file is an MIT permission grant [32].

### The shared shape

| Framework | Unit of extension | Discovery | Cursor owner | Per-record edit |
| --- | --- | --- | --- | --- |
| Kafka Connect | connector plugin, split into tasks [2] | not in the contract | framework, per source partition [2] | converter and SMT [4][5] |
| Debezium | source connector [10] | table include lists, not discovery | Connect, or a file under Debezium Server [11] | SMTs and envelope mapping [9] |
| Airbyte | source or destination actor [14] | `discover` returns a catalog [14] | source, opaque, echoed by destination [14] | not in the protocol [14] |
| Singer | tap or target [16][17] | `--discover` prints the catalog [18] | tap, opaque [16] | not in the spec [16] |
| Camel | component, addressed by endpoint URI [20] | not in the contract | consumer-specific | processors and EIPs [19] |
| Redpanda Connect | input, processor or output component [27] | not in the contract | input, via ack/nack [26] | processors [27] |

## What it means for Totem

**Adapters.** Every family separates "describe and configure" from "run", and
several make the description machine-readable. Airbyte's `spec` is a JSON Schema
that produces the configuration form [14]; Kafka Connect's `config()` is what
lets the framework validate a connector before running it [2]; Camel encodes
endpoint configuration in a URI [20]. Totem's adapter manifest already carries
schemas and grants. It needs two more declarations to reach parity: a config
schema, and an answer to "what things do you expose?". The second is discovery,
and it is the piece the current primitives do not name.

**Direction.** Kafka Connect uses different interfaces for sources and sinks [2],
Airbyte uses different actors [14], and Redpanda Connect types components as
inputs or outputs [27]. Camel gives one component both consumer and producer
roles [20]. Totem's principle 4 chooses Camel's side, and this research says that
is workable as long as direction is declared per path and schema in the manifest,
which is where Totem already puts its contracts. A single bidirectional adapter
contract is the stronger choice for a system that must let anything drive
anything. The frameworks that split direction did so because a broker or a
platform sat between the halves; Totem has no fixed middle.

Kafka Connect's remaining lesson is scheduling, not plumbing: tasks are stateless,
explicitly assigned, and fenced by generation [4][6]. Those ideas survive without
its topics, consumer groups and worker rebalancing.

**Flows.** A Kafka Connect connector is a half-flow, with one side fixed to Kafka
[2]. Airbyte's source and destination are two halves joined by the platform [14].
Totem's flow is the join, and the join must carry two things the connector
frameworks put there: selection (which streams or things) and mode (full or
incremental). Airbyte's configured catalog is exactly that object [14][15], and
Singer's catalog plays the same role with less structure [18]. Putting selection
in the flow rather than in the adapter keeps one adapter usable by many flows and
makes "why is this table not syncing" a flow question.

**Events.** Debezium's envelope is a ready-made convention for change events
[9]. Totem already separates commands from state; a `change@1` convention with
operation, before, after, source and timestamp keeps "what happened" distinct from
"what is true now" without adding a core type. The snapshot case is the useful
edge: a snapshot read is an `op` of `r`, not a change [9], and a flow that alerts
on changes must be able to tell the difference. Airbyte's state messages are a
second kind of event that must never reach consumers as data [14].

**Things.** Airbyte's stream, Singer's stream and Camel's endpoint are all a thing
with a schema and an address. None needs a device class, which supports principle
6. The missing piece is enumeration: things must be discoverable before they are
addressable, and a catalog is not a new primitive — it is a query over paths
returning things, schemas and grants, with the selection recorded in a flow.

**Stacking.** The frameworks show three distinct compositions, and Totem should
keep them distinct because they fail differently. A codec sits under a protocol
adapter and turns bytes into a payload. A mapper sits beside it and translates a
vendor schema into a Totem schema. A child adapter sits above it, as a Kamelet, a
Debezium Server sink, or a Camel component running inside Kafka Connect
[23][24][11]. All three are adapters, but a codec bug is a framing bug, a mapper
bug is a field bug, and a child-adapter bug is an ownership bug. Camel Kafka
Connector is the proof that wrapping an entire framework as one adapter is normal
rather than a special case, which is how a Home Assistant bridge would be
treated.

## Design implications

1. **Put a config schema in the manifest and generate every form from it.**
   Follow Airbyte's `spec` [14] and Kafka Connect's `config()` [2]: typed fields,
   defaults, required markers, and secret references rather than secret values.
   The CLI, MCP and UI adapters render that schema. No settings screen is written
   by hand, which keeps configuration UI out of the core (principle 9).

2. **Make discovery a request, not a startup side effect.** Add an adapter verb
   that returns a catalog of things, paths and schemas, and emit
   `thing.added`/`thing.removed` events when the answer changes [14][18].
   Discovery must be re-runnable and cheap, because remote accounts, bridges and
   buses change while the process runs.

3. **Keep the cursor opaque and out of events.** Store it through a storage
   adapter keyed by adapter id, thing id and schema; commit it only after the
   downstream acknowledgement; never parse it in the core [14][16][17]. The
   route's delivery class supplies the acknowledgement. The cursor is data the
   adapter owns, not a field the bus understands.

4. **Standardise a change envelope as a schema, not a core type.** Use Debezium's
   field names where they fit — `before`, `after`, `source`, `op`, `ts_ms` — in
   a `change@1` schema, with a distinct operation for snapshot reads [9]. Flows
   get a uniform way to say "this is an update, that is a snapshot" without the
   core knowing what a row is.

5. **Separate the three seams in the adapter API.** Wire codec, schema mapping
   and flow transform are different adapters with different failure modes, which
   is the useful part of Kafka Connect's converter/transform split [4][5]. A
   codec belongs to the protocol adapter; a mapper is its own adapter; a flow
   transform belongs to the flow engine.

6. **Give every route an error policy.** Default to fail-fast, opt into retry
   with backoff, and park failures to a path rather than a hidden queue, emitting
   a `delivery.failed` event with the cause. Kafka Connect's `errors.tolerance`
   and dead-letter topic [3] and Redpanda's nack [26] are the same idea with
   different defaults. A dead-letter path is an ordinary path that any adapter can
   watch.

7. **Promise at-least-once plus idempotency keys, not exactly-once.** KIP-618's
   exactly-once is a cluster-wide mode with transactions, generation fencing and
   per-connector opt-in, and Debezium still lists open correctness questions
   [6][7]. Totem's `reliable` class should mean at-least-once with a stable event
   id; de-duplication is an adapter's job.

8. **Record selection in the flow, not in the adapter.** Airbyte's configured
   catalog is the model: discovery lists what exists, the flow selects and sets
   the mode [14][15]. This keeps one adapter usable by many flows and keeps the
   adapter's grants independent of any one automation.

9. **Allow a flow to be packaged and mounted as an adapter.** A Kamelet packages a
   route template as a reusable endpoint [36]; Camel Kafka Connector is a whole
   framework published as a connector [24]. Totem gets the same effect with a
   child adapter started by the flow engine under a subset of its grants, and no
   new primitive.

10. **Support in-process and out-of-process adapters from day one.** Redpanda
    Connect ships compiled and gRPC plugins behind one component model [29].
    Totem needs the same split for Python or JavaScript adapters, crash isolation
    and independent deploys, with the wire protocol generated from the same
    schema as the public API (principle 11).

## Open questions

1. **Is discovery a core verb?** Options: request/response events using Totem's
   existing request pattern, a startup event stream, or both. Recommendation:
   request/response plus change events, because a startup-only answer goes stale
   as soon as a bridge gains a device.

2. **Where does cursor state live when no storage adapter is installed?**
   Options: adapter-local files, in-memory replay from the source, or a storage
   adapter required for `reliable` routes. Recommendation: require a storage
   adapter for `reliable` routes and leave `latest` routes with no persistence,
   which keeps principle 8 intact.

3. **Is `change@1` shipped in the box or just documented?** Options: a built-in
   schema with core support, or a convention that adapters implement. A built-in
   would privilege one payload shape; a convention risks drift. Recommendation:
   ship it as a standard schema in the registry, declared by whichever adapter
   emits it, with no special code in the core.

4. **How much transform belongs in a flow?** Options: per-event expressions only,
   adapters only, or both. Recommendation: both, with a hard rule that flows carry
   pure expressions and anything stateful is an adapter, so replay stays
   deterministic.

5. **What compatibility policy should the schema registry default to?** Options:
   backward (Schema Registry's default [13]), full, or none during research.
   Recommendation: backward by default with a per-schema override, enforced when
   a schema is registered rather than on every event.

6. **Do we need a de-duplication adapter in the box?** Options: yes, no, or an
   idempotency-key convention only. Recommendation: convention first, and ship a
   de-duplication adapter only when a real source such as a bank feed cannot
   supply stable ids.

7. **What is the licence boundary for schema conventions?** Airbyte's repository
   is under the Elastic License 2.0 [33], Debezium and Camel are Apache-2.0
   [34][35], the Benthos licence is an MIT grant [32], and Redpanda gates
   enterprise connectors behind a commercial licence [30]. Field names and
   protocol shapes are ideas rather than code, but principle 12 should say
   explicitly whether reusing a published field name is allowed. Recommendation:
   names and shapes yes, copied schemas or code no, recorded in the clean-room
   note.

## Sources

1. https://kafka.apache.org/44/kafka-connect/overview/
2. https://kafka.apache.org/44/kafka-connect/connector-development-guide/
3. https://kafka.apache.org/44/kafka-connect/user-guide/
4. https://docs.confluent.io/platform/current/connect/index.html
5. https://docs.confluent.io/kafka-connectors/transforms/current/overview.html
6. https://cwiki.apache.org/confluence/spaces/KAFKA/pages/153816406/KIP-618+Exactly-Once+Support+for+Source+Connectors
7. https://debezium.io/documentation/reference/stable/configuration/eos.html
8. https://debezium.io/documentation/reference/stable/features.html
9. https://debezium.io/documentation/reference/stable/connectors/postgresql.html
10. https://debezium.io/documentation/reference/stable/architecture.html
11. https://debezium.io/documentation/reference/stable/operations/debezium-server.html
12. https://docs.confluent.io/platform/current/schema-registry/fundamentals/index.html
13. https://docs.confluent.io/platform/current/schema-registry/fundamentals/schema-evolution.html
14. https://docs.airbyte.com/platform/understanding-airbyte/airbyte-protocol
15. https://docs.airbyte.com/platform/using-airbyte/core-concepts/sync-modes
16. https://raw.githubusercontent.com/singer-io/getting-started/master/docs/SPEC.md
17. https://raw.githubusercontent.com/singer-io/getting-started/master/docs/CONFIG_AND_STATE.md
18. https://raw.githubusercontent.com/singer-io/getting-started/master/docs/DISCOVERY_MODE.md
19. https://camel.apache.org/manual/architecture.html
20. https://camel.apache.org/manual/endpoint.html
21. https://camel.apache.org/manual/exchange.html
22. https://camel.apache.org/components/4.22.x/index.html
23. https://camel.apache.org/camel-kamelets/4.22.x/index.html
24. https://camel.apache.org/camel-kafka-connector/next/index.html
25. https://docs.redpanda.com/connect/get-started/about.md
26. https://docs.redpanda.com/connect/guides/delivery_semantics.md
27. https://docs.redpanda.com/connect/configuration/about/
28. https://docs.redpanda.com/connect/guides/streams_mode/about.md
29. https://docs.redpanda.com/connect/plugins/about.md
30. https://docs.redpanda.com/connect/get-started/licensing.md
31. https://www.redpanda.com/press/redpanda-acquires-benthos
32. https://raw.githubusercontent.com/redpanda-data/benthos/main/LICENSE
33. https://raw.githubusercontent.com/airbytehq/airbyte/master/LICENSE
34. https://raw.githubusercontent.com/debezium/debezium/main/LICENSE.txt
35. https://raw.githubusercontent.com/apache/camel/main/LICENSE.txt
36. https://camel.apache.org/components/4.22.x/kamelet-component.html
37. https://docs.redpanda.com/connect/guides/bloblang/about.md
