# Published performance numbers for an event-stream core on small hardware

Research for Totem, 2026-12-01. Every number below is somebody else's published
measurement, on somebody else's machine, unless it is labelled arithmetic. The
point is to bound Totem's design, not to predict its benchmarks.

## Summary

- Inside one process, an event costs hundreds of nanoseconds, not microseconds: a
  tokio mpsc handoff is 154 to 884 ns per message depending on task count [3], a
  wasm component call is 670 ns [4], and one log record encodes in 233 ns with
  serde_json and 26 ns with postcard [6].
- Crossing a process or network boundary costs two orders of magnitude or more
  than an in-process handoff: about 100 microseconds per 1 KiB tonic unary call
  on loopback [7], 10 to 21 microseconds per Zenoh message on a workstation [9],
  and roughly 3 microseconds per 100-byte message streaming over a Unix socket
  (arithmetic from [8]).
- The disk sets the real ceiling for anything durable. One SQLite transaction per
  row is 429 rows/s on an NVMe SSD [15]; one commit per event on a Pi 4B SD card
  is in the low tens per second at best, taking the measured 88 ms average
  random-write latency as one outstanding write [12]; batching the same NVMe
  writes reaches 2.5M rows/s [15].
- Durable, replicated routing on a Raspberry Pi cluster is 400 to 4,000 messages
  per second (NATS JetStream, sync R3 to async R1), against 411,000 messages per
  second for core NATS on the same nodes [11].
- Never measured, as far as this search found: throughput or latency for
  tokio::sync::broadcast itself, a sustained Home Assistant event rate on a Pi,
  wasmtime's memory per adapter, CBOR framed over a socket, and SQLite on a Pi SD
  card under a real event workload. Totem has to produce those numbers; they
  cannot be borrowed.

## How it works

### Channels inside the core

tokio::sync::broadcast is the obvious fan-out primitive for a bus. Its documented
behaviour matters more than any benchmark: a sent value is stored once and cloned
on demand for each receiver, the requested capacity is rounded up to the next
power of two, and a receiver that falls behind that ring gets RecvError::Lagged(n)
on its next read, with n the number of values it missed [1]. Capacity is
therefore a memory-versus-loss decision per subscriber, not a throughput knob.

I found no published throughput or latency result for broadcast at all. The Tokio
repository carries a Criterion harness that measures sender contention with many
receiving tasks and try_recv with 1, 4 and 16 receivers [2], but the project
publishes no numbers from it. Treat broadcast cost as unmeasured.

The closest published per-message figures are for tokio::sync::mpsc, from a small
benchmark by Frando that pushes 1,048,576 messages through one channel and reports
nanoseconds per message [3]. On an Intel i5-8250U laptop, release build:

| Scenario | tokio mpsc, ns per message |
| --- | --- |
| 2 tasks, multi-thread, merged receivers | 202 |
| 2 tasks, multi-thread, cloned senders | 240 |
| 2 tasks, current-thread, cloned senders | 154 |
| 16 tasks, multi-thread, cloned senders | 482 |
| 64 tasks, multi-thread, cloned senders | 845 |
| 512 tasks, multi-thread, cloned senders | 884 |

Two things follow. Per-message cost is dominated by scheduling and contention, not
by the payload, and it degrades by about 5x between 2 and 512 tasks. Frando's
harness also measured flume and async-channel on the same runs, so the table is
comparable across libraries rather than a single-library claim [3].

Wasm calls, measured in an August 2026 microbenchmark posted to the Wasmtime
Zulip, are in the same range: 1.69 ns for a native dylib call, 26.9 ns for a core
wasm module call, 670 ns for a component call, and 896 ns for a component
round-trip, for functions that add two arguments [4]. Wasmtime maintainers
confirmed the numbers were close to their own, said the component cost was higher
than it should be, and estimated that disabling the new async concurrency support
would speed component calls up by about 50% [4]. They also noted the cost is
mostly paid on the host-to-wasm boundary, not wasm-to-wasm or wasm-to-host [4].

### Serialisation: JSON, CBOR, protobuf

The Rust Serialization Benchmark runs the same payloads through every Rust
serialisation library on one machine and publishes the raw results [5][6]. Its log
dataset is 10,000 Apache-style access-log records (address, identity, userid,
date, request, status code, size) [23], which is closer to a Totem event than a
synthetic integer array: lots of short strings. The results below are from the
2026-11-05 run on an Intel Xeon 6975P with rustc 1.101.0-nightly [6], divided by
10,000 records by me:

| Format (library) | Encode, ns/record | Decode, ns/record | Bytes/record |
| --- | --- | --- | --- |
| savefile | 13 | 180 | 105 |
| wincode | 15 | 164 | 105 |
| serde-zap | 15 | 196 | 74 |
| bitcode | 17 | 144 | 70 |
| postcard | 26 | 195 | 72 |
| minicbor (CBOR) | 31 | 237 | 82 |
| cbor4ii (CBOR) | 39 | 420 | 141 |
| prost (protobuf), encode only | 77 | 273 | 88 |
| prost, populate and encode | 227 | 273 | 88 |
| rmp-serde (MessagePack) | 106 | 253 | 78 |
| simd-json | 153 | 399 | 183 |
| ciborium (CBOR) | 171 | 737 | 141 |
| serde_json | 233 | 460 | 183 |

Three findings matter. Binary is not automatically faster: ciborium decodes this
payload 60% slower than serde_json does, while minicbor, a different CBOR
implementation, decodes 2x faster than JSON. CBOR implementations differ by more
than 5x on encode among themselves. And the fastest encodes are Rust-specific
formats: savefile, wincode and serde-zap beat bitcode and postcard [6].

These are in-process, single-threaded, warm-cache numbers for a whole batch, so
they exclude allocation of the output buffer per message and any socket. The
benchmark runs one process with a fixed seed and publishes the CPU and compiler
with the results [5][6]; it is the best-documented cross-library comparison I
found, and it still does not measure Totem's payloads.

### Crossing a process or network boundary

**gRPC over HTTP/2.** A 2026 issue in the grpc-rust repository measured tonic
unary calls against a raw h2 path with gRPC framing, 1,024-byte payload, 20,000
calls after 1,000 warm-up calls, on macOS arm64 loopback [7]. Three runs:

| Lane | Average | p50 | p99 |
| --- | --- | --- | --- |
| tonic unary | 99.8 to 102.0 µs | 97.8 to 99.5 µs | 122 to 152 µs |
| raw h2, gRPC-like framing | 73.4 to 74.5 µs | 71.3 to 73.7 µs | 96 to 99 µs |

The repeatable gap of 25 to 28 microseconds is between the tonic unary path and
the raw h2 path, not the network: both lanes are loopback, and the raw h2 lane
carries the same gRPC framing, prost encode/decode and status trailers [7]. The
issue asks whether that gap is "mostly required by full gRPC/tonic semantics" and
leaves the exact cause open; a boxed tower wrapper added nothing measurable [7].
A single gRPC lane therefore tops out near 10,000 small calls per second before
the adapter does any work.

**Unix domain sockets.** Baeldung measured socat streaming 2 GB through anonymous
pipes, named pipes, Unix sockets and TCP sockets at four block sizes, on Linux, in
2025 [8]. At 100-byte blocks the Unix socket moved 245 Mbit/s and the named pipe
318 Mbit/s; at 1 MB blocks the Unix socket reached 41,334 Mbit/s [8]. That is
unidirectional streaming with no request/response pairing. Dividing 245 Mbit/s by
100-byte messages gives about 306,000 messages/s, or 3.3 microseconds per message
(arithmetic, mine). The same measurement says sockets beat pipes for large blocks
and lose for small ones, so "Unix socket is faster" is true at 10 KB and above on
that box, not for small messages [8].

**Zenoh.** The NTU comparison of Zenoh, MQTT, Kafka and DDS used an AMD Ryzen 7
5800X, 100 Gb Ethernet for the multi-machine case, Zenoh 0.7.0-rc, 64-byte latency
payloads, and half the median round-trip as latency [9]. Zenoh reached more than
4M messages/s for small payloads on one machine, and DDS about 2M [9].

| Target | Single machine, µs | Multiple machines, µs |
| --- | --- | --- |
| Zenoh, brokered (client mode) | 21 | 41 |
| Zenoh, peer to peer | 10 | 16 |
| Zenoh-pico | 5 | 13 |
| ping baseline | 1 | 7 |

Zenoh-Pico, the C implementation for microcontrollers, later published its own
results: on an ESP32-WROOM-32 latency is in the ~10 ms range, mostly because of
Wi-Fi, against ~4 ms for Zenoh-Pico on a PC over the same Wi-Fi network [10].
Manual batching raised ESP32 throughput by more than 50x, and fixing a
byte-by-byte copy path raised large-payload throughput on the PC tests by up to
100x [10]. Those are relative improvements, not absolute rates; the absolute
embedded throughput numbers are only in the post's charts.

**NATS on a Raspberry Pi cluster.** The Goldentooth cluster benchmarked a
three-node NATS 2.11 cluster on Raspberry Pis, using nats bench from inside a pod
over Cilium eBPF, 128-byte messages [11]:

| Mode | Throughput | Average latency |
| --- | --- | --- |
| Core NATS, 1 publisher | 151,413 msg/s | 6.60 µs |
| Core NATS, 4 publishers | 411,094 msg/s | 8.50 µs |
| JetStream, async, R1 | 4,144 msg/s | 951 µs |
| JetStream, async, R3 | 1,007 msg/s | 3.9 ms |
| JetStream, sync, R3 | 401 msg/s | 9.5 ms |

The JetStream runs wrote to SeaweedFS-backed persistent volumes over the cluster
network, and sync R3 waits for a Raft quorum on every message, so the 401 msg/s
figure is a worst case that includes network storage, not just the Pi's disk [11].
The ratio is the useful part: core pub/sub is roughly 1,000x faster than fully
synchronous, replicated, durable pub/sub on the same hardware.

### SQLite and the disk

SQLite in WAL mode has one writer and any number of readers, readers do not block
the writer and the writer does not block readers, and the WAL is checkpointed back
into the database automatically at 1,000 pages by default [13]. The synchronous
setting then decides what a commit costs: FULL syncs before returning and is the
default for a rollback journal; NORMAL still syncs at critical moments, is
corruption-safe in WAL mode, but a transaction committed under it can be rolled
back by a power loss or system crash, while application crashes are safe under
every setting [14].
SQLite's own documentation says NORMAL "provides the best balance between
performance and safety for most applications running in WAL mode" [14].

A 2023 benchmark on an Intel i7-9700K with a WD Blue SN500 NVMe SSD, SQLite
3.37.2, inserting 32-bit integers into a one-column table [15]:

| Method | Rows/s |
| --- | --- |
| Separate transaction per row | 429 |
| One transaction, separate statement per row | 522,000 |
| One transaction, reused prepared statement | 2,457,000 |
| Bound parameters, one row per insert | 2,701,000 |
| Copy between attached databases | 10,684,000 |

That 429 is the number to remember: with a commit per row on a fast SSD, SQLite
does 429 rows/s. Batching turns it into millions on the same hardware. Turning on
unsafe PRAGMAs (journal_mode=OFF, synchronous=OFF) gained only 10% on 100M
integers but 122% on 1M 1 KB strings [15].

The storage underneath matters more than any PRAGMA. Goldentooth ran fio for 30
seconds per test with direct=1 on a Pi 4B SD card, a USB stick on a Pi 4B, and a
Pi 5 NVMe drive behind Longhorn [12]:

| Metric | SD card, Pi 4B | USB stick, Pi 4B | NVMe via Longhorn, Pi 5 |
| --- | --- | --- | --- |
| Sequential write, MB/s | 31.97 | 12.50 | 50.56 |
| Random 4K write, IOPS | 722.7 | 214.7 | 4,981.7 |
| Random 4K write, average latency | 88.47 ms | 74.46 ms | 12.82 ms |

Read that SD card row carefully: 722 random 4 KiB writes/s and 88.47 ms average
latency describe a queue, not one outstanding write. SQLite serialises commits,
so the pessimistic planning number is one commit per 88 ms, about 11/s; the true
single-commit figure is somewhere between that and the IOPS number, which is why
it has to be measured on the board. Either way, a commit per event is the wrong
default: a hundred events per commit moves the same card into the low thousands
per second if SQLite's own work stays under the write time (arithmetic from
[12]). The sequential-write ceiling of 32 MB/s is the other end of the same
card.

Home Assistant's recorder documentation says the same thing from operational
experience: it warns that constant saving on a Pi SD card "might affect your
system's reaction time and life expectancy of the storage medium", recommends
raising commit_interval to 30 s, and defaults it to 5 s so that events are
"committed almost right away without trashing the disk when an event storm
happens" [18].

The SQLite maintainers resist a single WAL-versus-rollback table for exactly this
reason. In a 2020 forum thread they argued that a table covering storage,
filesystem, OS and SQLite version would be "clear, simple, and wrong": all of
those can affect the results significantly, and three of the four can affect them
by an order of magnitude or more [16]. Their guidance is to benchmark the actual
workload rather than trust a published ratio [16]. A vendor post from PowerSync
gives the practical summary: WAL plus synchronous=NORMAL "can reduce
per-transaction overhead from 30 ms+ to <1 ms", transactions give 2 to 20x,
prepared statements up to 1.5x, and secondary indexes cost up to 5x on inserts
[17]. Those are vendor claims without a published harness, so treat them as
direction, not measurement.

### Home Assistant

Home Assistant Core is a single Python application: one event loop, one thread, a
state machine and an event bus, with integrations writing state and everyone else
reacting to state_changed [20]. Core state and event handling therefore happens on
one thread, and the per-event cost is Python's, not the bus's.

Home Assistant's core repository carries a top-level benchmarks/ suite, run
under CodSpeed [24][25]. CodSpeed tracks the results per pull request and
publishes them at codspeed.io/home-assistant/core [25]. The suite covers the event
bus (fire with 0, 1 and 10 listeners; a listener rejected by an event_filter;
tracked and untracked state changes; dispatcher sends with 0, 1 and 10 receivers;
scheduling and cancelling a timer) and the state machine (create, update,
unchanged report, get, and full-list and entity-id reads at 10, 100 and 1,000
entities, plus an entity state write) [24]. Those are per-call costs under
CodSpeed's CPU-simulation instrument on CI, not a sustained event rate and not a
Raspberry Pi measurement. The developer documentation still describes the
architecture without numbers [20].

What it publishes for sizing is analytics: 748,388 installations counted, 582,890
of them (77.9%) sharing statistics, with averages of 417 states, 30 integrations,
14 automations, 6 apps and 2 users per installation, as of 2026-12-01 [19].
current_data.json names those fields avg_states, avg_integrations,
avg_automations, avg_addons and avg_users; they are averages, not medians [26].
Those averages are the only official sizing data available. For scale: 417 states
changing once a minute is about 7 events/s, and once a second is about 417
events/s (arithmetic, mine, bracketing the range rather than predicting a real
house). Either way a Pi-class box needs hundreds of events per second of
headroom, not tens of thousands.

The official hardware floor is a Raspberry Pi 4 or 5 with at least 2 GB of RAM
[21]; Home Assistant Green ships with a 1.8 GHz quad-core ARM, 4 GB of RAM and
32 GB of eMMC [22]. Those are requirements and specifications, not measurements
of what Home Assistant uses at runtime. I found no published figure for Home
Assistant's resident memory or its events per second on a Pi; that is unverified.

## What it means for Totem

The bus itself is cheap; every boundary around it is expensive. That is the whole
performance story, and it maps onto the primitives.

| Boundary | Published cost | One-lane ceiling |
| --- | --- | --- |
| serde_json encode, per record | 233 ns [6] | 4.3M events/s |
| postcard encode, per record | 26 ns [6] | 38M events/s |
| wasm component call | 670 ns [4] | 1.5M calls/s |
| tokio mpsc handoff | 154 to 884 ns [3] | 1.1M to 6.5M/s |
| Unix socket, 100-byte messages | ~3.3 µs (from [8]) | 306k/s |
| Zenoh peer to peer, workstation | 10 µs [9] | 100k/s |
| tonic unary, 1 KiB, loopback | 100 µs [7] | 10k/s |
| SQLite commit per event, NVMe | 2.3 ms [15] | 429/s |
| SQLite commit per event, Pi 4B SD | 88 ms, pessimistic [12] | ~11/s |

"Ceiling" is one lane at that cost with no queueing; real deployments sit below
it. The table is the argument for three design choices: keep the hot path
in-process, batch at every boundary, and make durability a per-route property.

**Event.** The event envelope (id, source, path, schema, bus time, source time,
quality, causality) adds maybe a hundred bytes and a handful of fields to encode;
at 233 ns for a 183-byte JSON record, the envelope is noise next to the payload
[6]. The cost that scales is the number of subscribers, because broadcast clones
the value per receiver [1]. Ten thousand events per second with twenty interested
adapters is 200,000 clones per second: fine for a 200-byte event, not fine if
events carry large payloads inline, which is the same conclusion PRIMITIVES.md
already reaches for video.

**Path and Schema.** Whatever the bus does per event has to fit in the same
budget as encoding it. A linear scan of route patterns, or parsing a schema name
per event, would cost more than the encode itself at 233 ns. Both need to be
compiled once: path patterns into a trie or prefix index, schema names into
interned integers. This is inference from the cost table, not a published
measurement.

**Adapter.** The measured gap between in-process wasm (670 ns) and gRPC (100 µs)
is about 150x [4][7]. Per-event calls into a wasm adapter are affordable at
thousands of events per second; per-event gRPC calls are not. The adapter ABI
should take a batch, so that a 100-event call at 670 ns amortises to 7 ns per
event, and the one boundary that must not exist on the hot path is a network
protocol between the core and a local adapter.

**Route and delivery class.** Invariant 4 in PRIMITIVES.md (delivery class) is a
cost decision with published numbers behind it. latest is broadcast plus a drop:
encoding is 13 to 233 ns per record [6] and an mpsc handoff is 154 to 884 ns [3],
but broadcast itself is unmeasured. reliable needs a spool and a commit policy; on
an SD card that is roughly 11 commits/s per event, or low thousands per second at
a hundred events per commit [12]. One mode's known costs are nanoseconds per
event, the other's milliseconds, so they cannot share a default.

**Grant.** The bus checks every event against grants (PRIMITIVES.md decision 3).
At 233 ns per encode, a grant check that costs a microsecond would triple the
per-event budget. The compiled grant table needs to be a lookup keyed by interned
id and schema, with pattern matching only at compile time. This is a budget
argument, not a measured one.

**Things and flows.** A bridge with fifty lights polling once a second is 50
events/s per bridge: nothing. The expensive direction is flows: a flow engine that
evaluates a thousand routes per event at 10,000 events/s is ten million rule
evaluations per second, which no published number here covers. The bus will not be
the bottleneck; route indexing will.

Nothing in these numbers contradicts the principles. The one that needs a decision
rather than a citation is durability: principle 8 says the core stores nothing and
a storage adapter can be removed, and the numbers say that adapter's commit policy
is the difference between 11 and 1,000 events/s.

## Design implications

1. **Publish a budget, then measure it.** Target 5,000 events/s sustained with p99
   under 1 ms in-process on a Pi 5-class board, and 50,000 events/s on x86, with a
   checked-in harness on a named machine. Nothing in this file is a Totem number.
2. **Batch at every adapter boundary.** The adapter ABI should carry a slice of
   events, not one event, with a minimum batch of 64. A 100-event wasm call costs
   about 7 ns per event instead of 670 [4]; a 100-event SQLite transaction moves
   a Pi SD card into the low thousands per second instead of roughly 11 [12].
3. **Default the storage adapter to WAL, synchronous=NORMAL, and a commit
   window.** Use 5 s by default and 30 s when the database is on removable flash,
   matching Home Assistant's guidance [18], and expose the window as config rather
   than hiding it. Offer FULL per commit only for schemas explicitly marked
   durable.
4. **Make the event cheap to clone, and cap the ring.** Store payloads behind an
   Arc or Bytes so a broadcast clone is a refcount bump, size the broadcast
   capacity by subscriber count and event size, and turn Lagged(n) into a bus
   event with the count, never a silent gap [1].
5. **Choose the bus encoding by measurement, not by reputation.** CBOR is not
   automatically faster than JSON; ciborium decoded 60% slower than serde_json on
   the same payload, while minicbor was 2x faster [6]. Pick one schema'd binary
   format for the bus, keep JSON at the HTTP and MCP edges, and verify with
   Totem's own events before freezing it.
6. **Keep adapters in-process by default.** Wasm at 670 ns per call versus 100 µs
   for a local gRPC call is the difference between a per-event hook and a
   per-second one [4][7]. Use an OS process only for adapters that need isolation,
   a different runtime, or hardware wasm cannot reach, and make those adapters
   batch by contract.
7. **Index routes and grants at compile time.** A per-event linear scan of routes
   or grant patterns cannot fit next to a 233 ns encode. Intern ids and schemas,
   compile path globs into a trie, and keep the per-event check to a lookup.

## Open questions

1. **What is Totem's target event rate?** Options: 1,000/s on a Pi (a conservative
   smart-home figure), 10,000/s (smart home plus a busy robot or camera-adjacent
   sensor), or 100,000/s (only credible on x86). I recommend 5,000/s sustained on
   a Pi 5 with a 10x burst, published as a benchmark, and revisiting after the
   first robot adapter.
2. **How durable is reliable on flash?** Options: fsync per event (about 11/s on a
   Pi SD card under the pessimistic reading), NORMAL plus a spool (fast, but the
   last seconds can roll back on power loss [14]), or FULL only for named
   schemas. I recommend NORMAL plus a bounded spool plus an explicit per-route
   durable flag, and documenting the loss window in seconds rather than hiding it.
3. **Which encoding is canonical on the bus?** Options: CBOR (self-describing,
   language-neutral, but implementation-sensitive), postcard or bitcode (the two
   smallest here, Rust-only), or JSON (universal, largest and slowest). I
   recommend CBOR with minicbor-class performance as the target, contingent on a
   Totem benchmark, with JSON generated at the API edge.
4. **Do adapters cross a process boundary by default?** The numbers favour
   in-process wasm; PRIMITIVES.md invariant 7 requires sandboxing grants, which
   wasm supplies. But radio and USB adapters cannot be wasm today. I recommend two
   tiers with one ABI, and a published per-tier cost so flows can see the
   difference.
5. **Is Home Assistant's event rate on a Pi knowable?** No published sustained
   events/s figure for a Pi exists, though the repository now benchmarks the
   per-event cost of its event bus and state machine under CodSpeed [24][25]. If
   the comparison matters for the write-up, someone has to instrument a real
   installation; otherwise cite only the 417-state average [19] and say it is an
   average, not a rate.
6. **Which transport for federation and hub-to-edge?** Core NATS is 151k msg/s on
   one Pi publisher and Zenoh is 10 µs peer to peer on a workstation, but JetStream
   sync R3 is 401 msg/s [9][11]. The choice depends on whether the link must
   survive a hub outage, which is a product decision, not a performance one.

## Sources

1. https://docs.rs/tokio/latest/tokio/sync/broadcast/
2. https://github.com/tokio-rs/tokio/blob/master/benches/sync_broadcast.rs
3. https://github.com/Frando/rust-channel-bench
4. https://bytecodealliance.github.io/zulip-archive/stream/217126-wasmtime/topic/About.20core.20module.20vs.20component.20call.20performance.html
5. https://github.com/djkoloski/rust_serialization_benchmark
6. https://github.com/djkoloski/rust_serialization_benchmark/blob/master/benchmark_results/2026-11-05_07-40-20.json
7. https://github.com/grpc/grpc-rust/issues/2833
8. https://www.baeldung.com/linux/ipc-performance-comparison
9. https://zenoh.io/blog/2023-03-21-zenoh-vs-mqtt-kafka-dds/
10. https://zenoh.io/blog/2025-04-09-zenoh-pico-performance/
11. https://clog.goldentooth.net/101_nats.html
12. https://clog.goldentooth.net/094_storage_benchmarks.html
13. https://www.sqlite.org/wal.html
14. https://www.sqlite.org/pragma.html#pragma_synchronous
15. https://voidstar.tech/sqlite_insert_speed/
16. https://sqlite.org/forum/info/b1697cd4fbbccfe3
17. https://powersync.com/blog/sqlite-optimizations-for-ultra-high-performance
18. https://www.home-assistant.io/integrations/recorder/
19. https://analytics.home-assistant.io/statistics/
20. https://developers.home-assistant.io/docs/architecture/core/
21. https://www.home-assistant.io/docs/installation/raspberry-pi/
22. https://www.home-assistant.io/green/
23. https://github.com/djkoloski/rust_serialization_benchmark/blob/master/benches/bench.rs
24. https://github.com/home-assistant/core/tree/dev/benchmarks
25. https://codspeed.io/home-assistant/core
26. https://analytics.home-assistant.io/current_data.json
