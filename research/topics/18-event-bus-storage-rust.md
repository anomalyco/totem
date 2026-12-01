# Event buses and storage in Rust for an event-stream core

## Summary

- Keep the core bus in-process. `tokio::sync::broadcast` delivers every event to every subscriber and reports exactly how many events a slow subscriber missed [1]; `watch` keeps only the latest value and cannot stand in for an event log [3].
- NATS is the best fit for the hub-to-edge link: core NATS is at-most-once with no storage, JetStream adds at-least-once delivery and replay, and leaf nodes let an edge dial out to a hub with no inbound connection [5][6][9].
- Zenoh is the better fit inside a LAN or device mesh: peer-to-peer by default, hierarchical key expressions, 4-6 bytes of wire overhead, and per-message reliability and congestion settings [11][12][13][15][16].
- SQLite in WAL mode is the right default embedded recorder: unlimited concurrent readers with one writer per file, and `synchronous=NORMAL` is corruption-safe but can lose recent commits on power loss [29][30][31].
- DuckDB, GreptimeDB, Kafka and Redpanda do not belong on the hot path of a single-box core: DuckDB permits one read-write process per file, and the others add a server or cluster to operate [35][41][24][25].

## How it works

Versions and statuses below are what the cited documentation and registries showed on 2026-12-01.

**In-process channels.** Tokio 1.54.1 is the current release of the runtime this core would use [1].

`tokio::sync::broadcast` is a multi-producer, multi-consumer ring buffer. A sent value is stored once and cloned for each receiver; every active receiver sees every value sent after it subscribed, and a new subscriber receives nothing from before its `subscribe()` call [1]. The requested capacity is rounded up to the next power of two. When a receiver falls further behind than that buffer, its next receive returns `RecvError::Lagged(n)`: the oldest values have been overwritten, `n` is the number lost, and the receiver resumes at the oldest value still retained [1]. `Sender::send` returns an error when no receivers exist, which for a bus with nothing subscribed is a normal condition, not a failure [2].

`tokio::sync::watch` retains only the last value per channel and tracks a seen/unseen cursor per receiver. The initial value counts as seen, so `changed()` waits for the next send [3]. It suits configuration and current state, not history.

`mpsc` is multi-producer, single-consumer. Bounded queues apply backpressure; the Tokio tutorial's explicit warning is that unbounded queues eventually exhaust memory [4].

| Primitive | Shape | What it retains | Natural Totem use |
| --- | --- | --- | --- |
| `broadcast` | Multi-producer, multi-consumer | Bounded ring of recent values | Fan-out of every event to subscribers |
| `watch` | Multi-producer, multi-consumer | One latest value | Config, and retained current state per (thing, schema) |
| `mpsc` | Multi-producer, single-consumer | Queue, bounded or unbounded | Per-subscriber work queue with backpressure |

**NATS.** Core NATS is publish/subscribe over dot-separated subjects with `*` matching one token and `>` matching one or more trailing tokens. It has no broker queue, no storage and no acknowledgement: delivery is at-most-once to whoever is connected at publish time, and the documented maximum payload is 1 MB [5]. Request/reply and queue groups are part of core NATS [5].

JetStream is the persistence layer. A stream binds one or more subject patterns and appends each matching message with a sequence number; a consumer is a server-side, stateful cursor that acknowledges messages, and an unacknowledged message is redelivered, which yields at-least-once delivery [6]. Consumers can start at the beginning of a stream, at a sequence number or at a time, so replay is built in [6]. Stream retention is `Limits` (size, age, count), `Interest`, or `WorkQueue` (delete once consumed); a stream created with the CLI defaults shown in the documentation had one replica [7]. The key-value store is not a separate database: a bucket is a JetStream stream named `KV_<bucket>`, a key is the last subject token, and a watch returns a snapshot followed by live updates [8].

A leaf node is a NATS server that opens an outbound connection to a hub and bridges only the subjects that have interest on the other side. The hub never dials the leaf, and the default leaf-node port is 7422 [9]. `async-nats` is the maintained Rust client; the older synchronous `nats` crate is deprecated [10].

**Zenoh.** Zenoh is a pub/sub/query protocol. Keys are `/`-separated UTF-8 chunks; key expressions add `*` for one chunk, `**` for anything including nothing, and `$*` for a partial chunk, and a key may not contain `*`, `$`, `?` or `#` [12]. Nodes run in peer mode by default, discovering each other by multicast on 224.0.0.224:7446 and by gossip; client mode keeps a single session to a router, which suits constrained devices, and router mode routes on their behalf [13]. The project claims 4-6 bytes of wire overhead [11].

Delivery is tunable per message: reliability is `Reliable` or `BestEffort` (default `Reliable`), and congestion control is `Block` or `Drop` (default `Drop`) [15][16]. Subscribers choose a FIFO channel that blocks when full or a ring channel that replaces older samples, which is a per-subscriber choice between backpressure and latest-value semantics [14]. Zenoh 1.0 shipped on 2024-10-21 [14]; the crate is 1.10.2 [18]. The Rust crate is the reference implementation, with a router daemon, plugins and an optional shared-memory transport [17]. Zenoh generates timestamps from a hybrid logical clock [14].

**iceoryx2.** A same-host zero-copy IPC middleware: services with publish/subscribe, events, request/response and blackboard, no central daemon, and multiple service setups can coexist on one machine or inside one process [19][20]. The crate is 0.10.1, still pre-1.0 [20]. It is an inter-process layer, not a network bus [19].

**Fluvio.** A distributed streaming engine written in Rust, with topics, connectors and WASM "smart modules" for transforms; Apache-2.0 [21][22]. The Rust client crate is 0.50.1 and its registry entry was last updated on 2025-07-04 [23]. The repository README carries a note that the project is transitioning to a fluvio-community hosted build and that installation currently uses a dev build of its version manager [21]. That is a status signal, not a verdict; see Open questions.

**Kafka and Redpanda.** Kafka topics are multi-producer, multi-subscriber logs; events are retained according to per-topic configuration rather than deleted on read. Topics are partitioned, events with the same key go to the same partition, order is guaranteed per partition, and partitions are replicated, with a replication factor of three described as the common production setting [24]. Kafka also offers exactly-once processing [24]. Redpanda speaks the Kafka API and describes itself as a fault-tolerant transaction log with topics, partitions, Raft replication and tiered storage to object storage [25]. Redpanda Community Edition is free in production on up to 50 cores across an organisation, and both editions are licensed under the Redpanda Community Edition License [26]. Kafka 4.4 is the release listed on the project site [24].

Two Rust clients: `rdkafka` wraps librdkafka and exposes consumer groups, automatic rebalancing, offset commits, idempotent and transactional producers, and read-committed consumers [27]. `rskafka` is deliberately minimal, with no offset tracking, consumer groups, transactions or built-in buffering, aimed at Kafka as a distributed write-ahead log [28].

| Transport | Topology | Delivery | Persistence | Operational shape | Fit for Totem |
| --- | --- | --- | --- | --- | --- |
| tokio `broadcast` | In-process | At-most-once per receiver, lag reported | Ring buffer only | None | Core bus |
| NATS core | Server or cluster | At-most-once, no acks | None | Separate server process | Live hub fan-out |
| NATS JetStream | On NATS | At-least-once, replay | Disk or memory streams | Same server | Durable hub delivery |
| Zenoh | Peer mesh, router, client | Reliable or best-effort per message | Storages plugin | Router optional | LAN, discovery, constrained devices |
| iceoryx2 | Same host | Service QoS | None | Library | Robot and sensor fan-out on one host |
| Fluvio | Cluster | Log | Yes | Rust cluster | Stream processing, status caveat |
| Kafka / Redpanda | Cluster | Log, at-least-once, EOS on Kafka | Yes | Broker cluster | Existing Kafka estates |

**Storage engines.**

SQLite in WAL mode lets readers and the writer proceed concurrently, but all processes must be on the same host and WAL does not work over a network filesystem [29]. One writer is allowed per database file; readers are unlimited [30]. The WAL checkpoints automatically at 1000 pages by default [29]. `synchronous=NORMAL` in WAL mode is safe from corruption and always consistent, but a transaction committed under it can be rolled back after a power loss; `FULL` is the durable setting [31]. SQLite is in the public domain [32].

From Rust, `rusqlite` is the synchronous wrapper; a `Connection` is `Send` but not `Sync`, so a connection belongs to one thread at a time [33]. `sqlx` is the async toolkit, and its SQLite driver is runtime-agnostic, though `SqlitePool` needs a runtime for timeouts and internal tasks [34].

DuckDB is an embedded relational DBMS with a columnar-vectorized engine aimed at OLAP [36]. One process can read and write a native database file; multiple processes may open it read-only. Within the writer process, MVCC and optimistic concurrency allow concurrent non-conflicting writes, and conflicting updates fail [35]. Multi-process writes require the Quack remote protocol or DuckLake with a PostgreSQL catalog [35].

redb is pure Rust, ACID, built on copy-on-write B+trees, with MVCC and documented multi-process access [37]. Its README declares the file format stable and publishes a benchmark table against LMDB, RocksDB, fjall and SQLite; those are the project's own numbers [38].

fjall is an LSM-tree engine with keyspaces, cross-keyspace atomic writes, LZ4 compression by default, optional serializable transactions, and key-value separation for large blobs. It is explicitly not a server and has no query language [39].

GreptimeDB is an observability database for metrics, logs and traces on a columnar engine over object storage, Apache-2.0, queried with SQL and PromQL [40]. It runs as one standalone process or as a distributed cluster with Metasrv, Frontend, Datanode and an optional Flownode [41]. Its releases page lists v1.3.2 and v1.4.0 nightlies [42].

**Time-series compression.** Gorilla's approach is delta-of-delta timestamps plus XOR of consecutive floating-point values; the paper reports a 10x reduction in storage footprint [45]. Prometheus stores samples in two-hour blocks with a write-ahead log, averages 1-2 bytes per sample, and compresses the WAL, enabled by default since 2.20.0 and roughly halving it [43]. ClickHouse exposes the same family as codecs: `Delta`, `DoubleDelta`, `Gorilla` (XOR of floats) and `T64` bit-cropping, combinable in a pipeline with general-purpose LZ4 or ZSTD [44]. Prometheus's guidance notes that reducing the number of series is usually more effective than tuning compression, because compression works within a series [43].

| Engine | Data model | Concurrency | Fit for Totem |
| --- | --- | --- | --- |
| SQLite | Relational, row-oriented | Many readers, one writer | Default recorder and history |
| DuckDB | Columnar-vectorized OLAP | One read-write process, many read-only | Analytics over Parquet exports |
| redb | Embedded KV, B+tree | MVCC, documented multi-process access | Current-state and index store |
| fjall | Embedded KV, LSM | Keyspaces, optional serializable transactions | Write-heavy spool if SQLite is outgrown |
| GreptimeDB | Time-series over object storage | Server, standalone or distributed | Hub-scale telemetry, optional |

## What it means for Totem

The core is one process with one event stream. That makes the in-process bus the only transport that is always present: `broadcast` for fan-out, a bounded queue per subscriber, and explicit lag accounting. A network broker is then an adapter, not the core.

- **Events.** An event should be cheap to clone on the bus. Broadcast stores the value once and clones per receiver [1], so a deep payload clone would make fan-out cost proportional to the number of subscribers. `Arc<Event>` or an equivalent handle is the natural representation, and it matches the rule that large media travels as a handle rather than a payload.
- **Adapters.** A NATS or Zenoh connection is a bus adapter: it owns a subtree of paths, translates Totem events into messages, and translates messages back into events. It stacks like any other adapter. A hub adapter owns the connection, an edge adapter owns a leaf or client session, and a recorder adapter simply subscribes to `/**`.
- **Flows.** Flows see events, never transports. A poller and a NATS subscription produce the same events, so the push/pull rule holds; NATS pull consumers and Zenoh queryables stay inside their adapters.
- **Things.** A thing on another Totem is a path owned by a federation adapter. Its immutable id still comes from the originating node and the path is only a mount, which is the same shape as hub and edge nodes.
- **Storage.** Persistence is a subscriber with a grant to read `/**` and answer history requests. Removing it leaves a purely real-time system, as principle 8 requires. A storage adapter that can be removed without touching the core also satisfies the rule that a built-in gets no privileged path.
- **Grants.** A bus adapter's grant covers the subjects or key expressions it may publish and subscribe to. The mapping from Totem paths to those names must be total and reversible, or a grant on `/site/hue/**` could silently cover a neighbour's keys.
- **Payloads.** The 1 MB NATS payload maximum agrees with the event model: video, audio and large blobs travel as short-lived handles, not as event payloads [5].

What the research does not support is making NATS the core bus. It is a separate server process with its own storage and delivery semantics [5][6], and a single-box Totem has to run with no broker at all.

## Design implications

For a single box the stack is the in-process bus, one SQLite recorder and, only if needed, one redb state store; no broker, no cluster. For hub and edge it is the same edge stack plus a NATS leaf node, with JetStream and optionally GreptimeDB on the hub. The numbered items below make that concrete.

1. **Core bus: broadcast plus a bounded queue per subscriber.** One `broadcast::Sender<Arc<Event>>` with a power-of-two capacity (4096 is a reasonable start), and one forwarding task per subscriber that writes into a bounded `mpsc` sized from its manifest. On `Lagged(n)`, emit a core `bus.lagged` event naming the subscriber and the count, then let the subscriber's delivery class decide whether to resync from the recorder. Never use an unbounded queue [4].
2. **Two delivery classes, implemented once.** `latest` maps to watch or ring semantics, coalescing per (thing, schema); `reliable` maps to a spool with acknowledgement. Do not fake `reliable` with a larger broadcast buffer: broadcast overwrites the oldest events and reports the loss only after the fact [1].
3. **Refuse a `reliable` route when no spool adapter is installed.** A reliable route needs somewhere to put events while its consumer is down. Failing at route creation is honest and fails closed; silently degrading to at-most-once is the alternative. Recommendation: refuse, with a specific error (see Open question 1).
4. **Keep Tokio types out of the adapter API.** The public surface should be `publish(event)` and `subscribe(route) -> stream`, so an out-of-process or WASM adapter can implement the same contract. The broadcast implementation is a core detail, not part of the adapter contract.
5. **Default recorder: SQLite through rusqlite, one writer thread.** WAL mode, `synchronous=NORMAL`, one connection on a dedicated thread because `Connection` is `Send` but not `Sync` [33], batched commits, and separate read connections for queries [29]. Use `FULL` only for an audit tier where losing the last commits after a power cut is unacceptable [31]. `sqlx` is the alternative when the adapter is already async [34], but it does not remove SQLite's single writer.
6. **Append-only schema with partition-based retention.** A proposal: `events(seq, id, thing_id, path, schema, ts, caused_by, provenance, payload)`, indexed by `(thing_id, schema, ts)` and by `ts`. Retain by daily partition tables and `DROP TABLE` rather than mass `DELETE`, which avoids vacuum and index churn. The exact schema belongs to the storage adapter, not the core.
7. **At most one non-SQL store.** redb for a current-state or index adapter if read latency matters [37]; fjall only if the append rate outgrows SQLite's single writer: an LSM absorbs writes better, and it offers keyspaces and LZ4 [39]. Running SQLite, redb and fjall together multiplies recovery, backup and migration paths for no product gain.
8. **DuckDB is a query adapter, not the recorder.** It is columnar-vectorized and OLAP-oriented [36], and a native file has one read-write process [35]. Use it over Parquet exports, or as an optional analytics adapter, never as the ingest path.
9. **GreptimeDB only at hub scale.** Distributed mode adds Metasrv, Frontend and Datanode, with object storage as the primary store [41]. That is a reasonable optional telemetry store for a hub, not a dependency for a single box.
10. **Hub and edge default: NATS.** Core NATS for live events, JetStream for durable delivery and replay, and a leaf node on each edge with an outbound-only connection [5][6][9]. Give each Totem instance a subject prefix and map paths deterministically; reject paths that cannot be encoded. The edge recorder doubles as the outbound spool: track the last acknowledged stream sequence and replay from it after a reconnect. Accept that this puts a NATS server process on each edge box; the core still runs without it.
11. **Zenoh as the LAN and robotics adapter.** Peer mode for discovery on a LAN, client mode on constrained devices, and a mapping from `Reliable`/`Block` to `reliable` and `BestEffort`/`Drop` to `latest` [13][15][16]. Do not run NATS and Zenoh by default; two transports double the failure modes.
12. **iceoryx2 stays host-local.** Use it behind a stream-handle adapter for camera, IMU or robot data on one machine. It is IPC, not a network fabric [19][20].
13. **Kafka and Redpanda only for existing Kafka users.** `rdkafka` for full semantics [27], `rskafka` only for a minimal log [28]. Redpanda's licence needs a review before it ships as a default component [26].
14. **Compression after correctness.** Store opaque payloads with Zstd per block first. Add delta-of-delta timestamps and Gorilla XOR only for typed numeric series, using Prometheus's 1-2 bytes per sample as the yardstick [43][44][45].

## Open questions

1. **Reliable routes without a spool.** Refuse them at creation (recommended), or accept them and degrade to `latest` with a warning? Refusing keeps the delivery class honest but makes the first install more demanding.
2. **One federation transport or two.** NATS as the default with Zenoh as an opt-in adapter is the recommendation; the cost is maintaining two integrations and two sets of grants. A NATS-only v1 is smaller but leaves LAN discovery and constrained devices unsolved.
3. **SQLite's write ceiling on Totem's target hardware is unverified.** A benchmark at 1k and 10k events per second with realistic payloads is needed before fixing the default. The single-writer limit is real [30]; whether it matters at home scale is an empirical question.
4. **Does the default install ship a storage adapter?** Principle 8 permits a storage adapter with rolling retention but says nothing is stored unless one is installed. Whether that adapter is on by default, and for how long it retains, is a product decision. Recommendation: ship it enabled with a short rolling window; the exact period is a product decision, not a research result.
5. **Cross-node ordering.** Per-node sequence plus a hybrid logical clock, as Zenoh uses [14], versus a single hub-assigned order. Recommendation: per-node sequence, HLC for federation, and never claim a global total order.
6. **Long-term telemetry.** GreptimeDB, Prometheus, or Parquet plus DuckDB are three different operational shapes. Recommendation: Parquet plus DuckDB for a single box, GreptimeDB only when a hub already needs a telemetry server.
7. **Fluvio.** Worth revisiting once the community-hosted release settles; the client cadence and the README's transition note make it a poor default today [21][23]. Its future status is unverified beyond that note.
8. **Wire encoding of event payloads.** Schema-encoded (protobuf or JSON) versus opaque bytes with a schema id. This affects NATS and Zenoh payload sizes and every non-Rust adapter. Recommendation: carry the schema id and the encoded payload as bytes, and let the schema registry own the encoding.
9. **Queryable things.** Do non-event devices need a request path over Zenoh queryables, or is request-as-event enough? Recommendation: request-as-event in v1, revisit only if a device speaks nothing else.

## Sources

1. https://docs.rs/tokio/latest/tokio/sync/broadcast/index.html
2. https://docs.rs/tokio/latest/tokio/sync/broadcast/struct.Sender.html
3. https://docs.rs/tokio/latest/tokio/sync/watch/index.html
4. https://tokio.rs/tokio/tutorial/channels
5. https://docs.nats.io/learn/core-nats/
6. https://docs.nats.io/concepts/jetstream
7. https://docs.nats.io/learn/jetstream/your-first-stream
8. https://docs.nats.io/learn/key-value/
9. https://docs.nats.io/learn/topologies/leaf-nodes
10. https://docs.rs/async-nats/latest/async_nats/
11. https://zenoh.io/docs/overview/what-is-zenoh/
12. https://zenoh.io/docs/manual/abstractions/
13. https://zenoh.io/docs/getting-started/deployment/
14. https://zenoh.io/blog/2024-10-21-zenoh-firesong/
15. https://docs.rs/zenoh/latest/zenoh/qos/enum.Reliability.html
16. https://docs.rs/zenoh/latest/zenoh/qos/enum.CongestionControl.html
17. https://github.com/eclipse-zenoh/zenoh
18. https://docs.rs/zenoh/latest/zenoh/
19. https://github.com/eclipse-iceoryx/iceoryx2
20. https://docs.rs/iceoryx2/latest/iceoryx2/
21. https://github.com/fluvio-community/fluvio
22. https://www.fluvio.io/
23. https://crates.io/api/v1/crates/fluvio
24. https://kafka.apache.org/intro/
25. https://docs.redpanda.com/current/get-started/architecture/
26. https://docs.redpanda.com/current/get-started/licenses/
27. https://docs.rs/rdkafka/latest/rdkafka/
28. https://docs.rs/rskafka/latest/rskafka/
29. https://www.sqlite.org/wal.html
30. https://www.sqlite.org/whentouse.html
31. https://www.sqlite.org/pragma.html
32. https://www.sqlite.org/copyright.html
33. https://docs.rs/rusqlite/latest/rusqlite/struct.Connection.html
34. https://docs.rs/sqlx/latest/sqlx/
35. https://duckdb.org/docs/2.0/connect/concurrency
36. https://duckdb.org/why_duckdb
37. https://docs.rs/redb/latest/redb/
38. https://github.com/cberner/redb
39. https://docs.rs/fjall/latest/fjall/
40. https://github.com/GreptimeTeam/greptimedb
41. https://docs.greptime.com/user-guide/concepts/architecture/
42. https://github.com/GreptimeTeam/greptimedb/releases
43. https://prometheus.io/docs/prometheus/latest/storage/
44. https://clickhouse.com/docs/reference/statements/create/table/codec
45. https://www.vldb.org/pvldb/vol8/p1816-teller.pdf
