# History and statistics: recorder schema, retention and time-series storage

## Summary

- Home Assistant's recorder is a relational schema, version 53: every state change and event is a row, raw history lives 10 days by default, hourly statistics indefinitely [1][7][8].
- Only sensor entities with a `state_class` produce statistics, and the class decides whether a period stores min/mean/max or a running sum with reset handling [2][3][8].
- The Energy dashboard reads those statistics rather than entities, and a sensor excluded from the recorder produces none [3][4][5].
- Retention is row deletion plus a monthly repack; the failures on record follow from asking one mutable SQL file to handle append-heavy ingest, range queries and bulk expiry [1][6][10][11][12].
- The time-series systems surveyed here write immutable time units and apply retention by age at the storage layer, where HA uses row deletes and a repack [15][18][21][23][24][25][27].

## How it works

### The recorder schema

Home Assistant's recorder stores entity history in SQL. SQLite is the default and recommended engine, with the database in `home-assistant_v2.db` in the configuration directory; MariaDB 10.3+, MySQL 8.0+, PostgreSQL 12+ and SQLite 3.40.1+ are also supported, and changing engine loses existing history because data migration is not supported [1]. The recorder is enabled by default as a dependency of the History integration [1].

The contributor documentation describes schema version 53, last updated 2026-10-12; the recorder documentation was serving version 2026.11.3 on 2026-12-01 [1][7]. The documented schema is a fixed set of tables with B-tree indexes [7].

| Table | One row per | Columns that matter |
| --- | --- | --- |
| `states` | state update | `metadata_id`, `state` (up to 255 characters), `last_updated_ts`, `last_changed_ts`, `last_reported_ts`, `old_state_id`, `attributes_id`, context ids, `origin_idx` [7] |
| `states_meta` | entity | `metadata_id`, `entity_id` [7] |
| `state_attributes` | unique attribute set | `hash`, `shared_attrs` as JSON [7] |
| `events` | event other than `state_changed` | `event_type_id`, `data_id`, `time_fired_ts`, context ids, `origin_idx` [7] |
| `event_types`, `event_data` | unique type, unique payload | name string; `hash` and `shared_data` as JSON [7] |
| `statistics_short_term` | 5-minute period | `metadata_id`, `start_ts`, `mean`, `mean_weight`, `min`, `max`, `state`, `sum`, `last_reset_ts` [8] |
| `statistics` | 1-hour period | the same columns [8] |
| `statistics_meta` | statistic | `statistic_id`, `source`, `unit_of_measurement`, `unit_class`, `mean_type`, `has_sum`, `name` [8] |
| `recorder_runs` | recorder start and stop | `start`, `end`, `closed_incorrect` [7] |

Repeated values are interned in `states_meta`, `state_attributes`, `event_types` and `event_data`, so most queries join [7]. Timestamps ending in `_ts` are Unix seconds in UTC stored as floating point numbers, and context ids are 16 bytes of binary [7]. The three state timestamps mean different things: `last_changed` moves only when the state value changes, `last_updated` when the value or any attribute changes, and `last_reported` every time the integration reports a state even if nothing changed [9]. The latter two are stored as NULL when they equal `last_updated_ts` [7].

`state_changed` events are not duplicated into `events`; the `states` table is their record, and `last_updated_ts` is the time the event fired [7][9]. Each state points at the previous one through `old_state_id`, so a change chain is a linked list inside the table [7]. Indexes are `(metadata_id, last_updated_ts)` and `context_id_bin` on `states`, and `(event_type_id, time_fired_ts)` and `context_id_bin` on `events` [7]. Renaming an entity rewrites `states_meta.entity_id`, so its history follows the new name [7].

### States, events and statistics

The three kinds of history answer different questions and have different lifetimes.

| | Written when | Holds | Kept | Serves |
| --- | --- | --- | --- | --- |
| `states` | a state value or attribute set changes | value, attribute-set reference, three timestamps, context | 10 days by default | History panel and history graphs [3][8] |
| `events` | any event other than `state_changed` fires | type, payload reference, fired time, context | the same purge window | Activity panel and event queries [1][8] |
| `statistics_short_term` | every 5 minutes, from `states` | mean, min, max or state, sum | purged with the states | power graphs of about a week or less [3][8] |
| `statistics` | every hour, from the short-term rows | the same columns | never deleted automatically | Energy dashboard, long-term graphs, statistic card [3][8] |

Short-term rows are compiled every five minutes from states, long-term rows every hour from the short-term rows [8]. `statistics_runs` records compiled periods so a restart does not repeat one and missed periods are caught up [8]. At 24 rows per sensor per day, the hourly table is small enough to keep forever [8].

Only sensor entities get statistics this way; lights and switches do not [3]. A sensor qualifies when it has a state class, its state is numeric, and the recorder records it [3]. Integrations can also import statistics without a sensor entity, using an ID of the form `domain:name` and a `source` that is the integration's domain rather than `recorder` [3][8].

### State classes and the arithmetic of totals

`state_class` marks a sensor as numeric and opts it into long-term statistics [2]. The four values decide what a period stores [2][3]:

| State class | Meaning | Stored per period |
| --- | --- | --- |
| `measurement` | a value right now, such as temperature or power | mean, min, max [3][8] |
| `measurement_angle` | an angle right now, such as wind direction | circular mean and `mean_weight` [3][8] |
| `total` | a total that can rise and fall, such as a net meter | state, sum, `last_reset_ts` [3][8] |
| `total_increasing` | a total that only rises but restarts at zero | state, sum [3][8] |

The mean is weighted by time, so a value held for four minutes counts four times as much as one held for one minute [3]. For `total`, the sum grows by the difference between the new and old value; when `last_reset` changes, a new cycle starts at zero and the first value after the reset is added in full [2]. For `total_increasing`, a drop of more than 10% counts as a meter reset and the sum continues without a negative amount; a drop of 10% or less counts as noise and the sum goes down; a negative value is skipped with a warning [3]. The first value a statistic sees is the zero point of its sum [2][3].

Those rules are policy, not physics. The 10% threshold is a heuristic, and the documentation warns that a value computed from noisy readings can drop by mistake [2]. The class also constrains the unit: device classes that count something up, such as energy, gas and water, allow only `total` and `total_increasing` [2].

A unit change within the same kind (W to kW) keeps statistics running in the original unit while the graph shows the current one. An incompatible change (kWh to m³), removal of the state class, or a switch between measurement and measurement angle stops statistics until fixed [3]. Deleting a sensor leaves its long-term statistics behind, and excluding it from the recorder later does not remove statistics already compiled; both are cleaned up manually [3].

### The Energy dashboard

The Energy dashboard works with electricity, gas and water, and separates consumption, production and storage [4]. It reads the long-term statistics of energy, gas and water sensors; for power graphs of about a week or less it reads the short-term statistics instead [3]. Configuration selects statistics, not entities, and statistics imported by an integration can be selected like sensor statistics [5].

A grid connection holds the consumption statistic and, optionally, the return-to-grid statistic. Multiple tariffs are modelled as one connection each, and a power sensor may appear on only one connection because it measures the whole meter [5]. The troubleshooting note is the useful part: if a sensor cannot be selected, the recorder is not recording it [5]. Excluding a sensor therefore removes it from the dashboard as well as from history [3][5].

### Purge and retention

Purge runs automatically every night at 04:12 local time, and `purge_keep_days` defaults to 10 [1]. The `recorder.purge` action deletes events and state changes older than the requested number of days; it does not immediately reduce disk usage, and `repack` rewrites the entire database to reclaim space, which the docs call heavy and temporarily disk-hungry [6]. A separate `auto_repack` runs on the second Sunday of each month after the purge [1].

Writes are batched: `commit_interval` defaults to 5 seconds, and 0 commits as soon as possible [1]. The docs recommend a higher interval, for example 30 seconds, on SD-card installs, and warn that constant saving can affect responsiveness and the life of the storage medium [1].

Disk headroom is part of the design. A rebuild, repair or repack can happen at any time and may need a copy of the data, so at least as much free space as the database size must exist; SQLite corruption recovery asks for 2.5 times that [1]. Long-term statistics sit outside this machinery: never deleted automatically, only manually in the Statistics tab [3]. The bet is explicit: keep raw data briefly, keep hourly summaries indefinitely [3][8].

### Known database problems

| Problem | Evidence | Mechanism |
| --- | --- | --- |
| Database corruption during purge | open issue #115765, opened 2024-04-17, 168 comments [10] | purge deletes rows from a live file [1][6] |
| Unclean shutdowns leave SQLite failing validation | open issue #109343, opened 2024-02-02, 102 comments [11] | one file holds everything; a crash interrupts a write [1] |
| Event floods outrun the writer | open issue #179702, opened 2026-08-21, title updated 2026-11-13, reports a 1.5M backlog against a 23× limit with recording enabled and the writer wedged [12] | one writer, and a comment traces part of it to chained states inserted one at a time [12] |
| No reconnect after a connection is lost | open issue #180041, opened 2026-08-24 [13] | retries happen at startup only, so a dropped connection stays dropped [13] |
| Nightly purge fails on foreign keys | open issue #187903, opened 2026-10-21 [14] | deletion order across related tables [14] |
| Statistics stop on unit or state-class change | documented failure mode [3] | the stored series is no longer comparable [3] |

The mechanism column is interpretation rather than a documented diagnosis, and these are not all schema problems: #180041 is a lifecycle bug any adapter with a connection could have. A common thread is that one mutable relational file serves append-heavy ingest, range queries, bulk deletes and in-place migration at once [1][6][7].

### Time-series designs

The systems built for metrics make the opposite trade: writes are append-only and the unit on disk is immutable, which lets retention work on units rather than rows [15][18][21][23][27].

| | Written as | Indexed by | Expires by | Rollups |
| --- | --- | --- | --- | --- |
| HA recorder | rows, with interned strings and JSON [7] | B-tree on entity and time [7] | row delete, then repack [1][6] | fixed 5-minute and hourly tables [8] |
| Prometheus | 2-hour blocks of chunks plus a WAL for the head [15] | label set, with a per-block symbol table and postings [17] | whole blocks, by age or size; deletes are tombstones [15] | compaction only; the local TSDB documents no downsampling [15] |
| InfluxDB 1.x | 7-day shards of columnar TSM files, with WAL and cache [18] | measurement, tag set and field [18] | drop a shard through its retention policy [18][20] | continuous queries into another retention policy [20] |
| InfluxDB 3 Core | Parquet files in object storage plus a WAL [21] | not covered by the sources read | query-time filter, then background deletion [22] | not covered by the sources read |
| TimescaleDB | chunks of a PostgreSQL hypertable [23] | time index per chunk [23] | drop whole chunks [25] | continuous aggregates, refreshed in the background [24] |
| VictoriaMetrics | per-month partitions, merged in the background [27] | IndexDB, pruned with its partition [27] | drop partitions past `-retentionPeriod` [27] | not covered by the sources read |

Prometheus groups samples into two-hour blocks of chunks, index and metadata, and secures the in-memory head block with a WAL in 128 MB segments [15]. Deletions go to tombstone files, and a block must be fully expired before removal [15]. Compaction merges two-hour blocks into blocks spanning up to 10% of retention or 31 days, whichever is smaller [15]. Retention defaults to 15 days and can be set by time, size, or both, whichever triggers first [15]. The docs quote 1 to 2 bytes per sample from encoding floats as XOR deltas and timestamps as delta-of-delta [15][16]. The index deduplicates strings in a symbol table, sorts series by label set, and maps label pairs to series through postings [17]; the label set, not the sample, is the unit of indexing.

InfluxDB 1.x is LSM-shaped: a WAL in 10 MB segments, an in-memory cache merged with read-only TSM files of sorted compressed series, and a compactor [18]. An unlimited retention policy creates a shard per seven-day block, each with its own WAL and TSM files [18]. Its documented assumptions are blunt: duplicate writes overwrite, deletes and updates are rare and therefore restricted, writes arrive in ascending time order, and points have no IDs [19]. A continuous query writes rollups into a second retention policy and only runs on recent data unless a `FOR` clause widens the window [20].

InfluxDB 3 Core keeps the durable copy as Parquet in object storage: the write buffer flushes to a WAL every second, up to 900 WAL files (about 15 minutes) stay queryable, and data is written to Parquet every ten minutes while the latest five minutes stay in memory [21]. Retention is enforced at query time; expired points may remain on disk until the retention service deletes them, and the default is no expiry [22].

TimescaleDB keeps PostgreSQL semantics and partitions a hypertable into chunks by time, with a time index created automatically and indexes per chunk [23]. Retention drops a chunk only when all of its data is inside the retention range, avoiding row-by-row deletion and defragmentation [25]. Continuous aggregates are hypertables that track changes and refresh in the background [24], and hypercore keeps new data in a rowstore before converting it to a columnstore the vendor says compresses up to 98% [26].

VictoriaMetrics writes per-month partitions and merges them in the background; a partition that stops receiving writes eventually stops being merged [27]. Retention defaults to one month (31 days), minimum 24 hours, and the docs recommend pruning with the retention flag rather than deleting series, since deleted series keep disk space until a merge and IndexDB entries until the partition expires [27].

## What it means for Totem

**Events.** HA's `states` table works because every recorded entity shares one shape: an entity id, a string state, an attribute bag and three timestamps [7][9]. Totem's things do not share a payload shape; each speaks schemas. History therefore cannot be one table of states. It is a stream of typed events with a common envelope (id, thing id, schema, observed time, received time, payload, `caused_by`), and "current state" stays what the primitives already say: the bus's retained latest event, not a row.

**Adapters.** Storage is an adapter, and so is the thing that computes statistics. HA fuses them: the recorder both persists states and runs the statistics job [1][8]. Totem should keep them separable, because aggregation rules are policy that different domains want to change independently. A rollup adapter subscribes to raw events and emits aggregate events; a storage adapter persists what it is routed. Both are removable, and neither is privileged.

**Flows.** A flow decides that a meter's readings should be aggregated hourly and a door sensor's should not. That is a route plus a transform, not a core table. HA offers no such choice of method: a sensor's class fixes how it is aggregated [2][8]. In Totem a flow can route a schema to one rollup and not another, which is how a bank feed keeps every transaction while a power sensor keeps hourly sums.

**Things.** The semantics HA attaches to the entity (`state_class`, `device_class`, unit) must live somewhere in Totem. The natural place is the schema and the adapter that emits it: `power@1` says its unit is watts and its kind is measurement; `energy@1` says kWh and a counter that can reset [2][3]. No device type enters the core, and a car battery and a home meter can both emit `energy@1`.

Principle 7 puts aggregation first, and this is that phase: without a place for every source's data, nothing later has a substrate, and HA's experience says it must be cheap to keep and cheap to expire [1][6].

## Design implications

1. **One storage contract with three tiers: raw, short-window and long-window.** The adapter declares its tiers and resolutions and answers the same query regardless of tier. HA needs two mechanisms, row purge for states and permanent tables for statistics [1][3][8]; one contract makes the policy visible.

2. **Expire by dropping segments, never by rewriting.** Write each schema's events into immutable segments keyed by hour or day, then delete whole segments when they fall out of retention. This is the biggest change from HA, where purge does not free space and repack rewrites the file [6], and it removes the failure mode behind the open corruption-during-purge issue [10].

3. **Make rollups events, not a private table.** A rollup adapter emits `aggregate.measurement@1` (count, min, max, mean, time weight), `aggregate.counter@1` (first, last, sum, reset time) and `aggregate.state@1` (last value, duration per state) with `window_start`, `window_end` and an aggregation version. HA hard-codes statistics inside the recorder and cannot recompute them once the raw states are purged [3][8]; observable aggregate events can be replayed, recomputed and read by more than one client.

4. **Put metric semantics on the schema, not in a device table.** A schema annotation should carry `unit`, `kind` (`measurement`, `counter`, `angle`, `state`), an optional reset field, and whether the mean is time-weighted. HA's equivalent is a per-entity field the recorder interprets [2]; on the schema, any adapter's data can be aggregated without the core knowing what a sensor is.

5. **Key history by thing id and schema, never by path.** HA rewrites `states_meta.entity_id` on rename so history follows the name [7]. Totem's ids are stable, so the index should be `(thing id, schema, time)`, with the path stored on the event as written for audit and resolved to the current path at query time. Otherwise a rename becomes a write over history.

6. **Normalise units at the edge and record the normalised unit.** HA keeps statistics in the sensor's original unit and converts for display, which is why an incompatible change stops the series [3]. A conversion adapter should emit a canonical unit and the aggregate should state it, so storage never guesses.

7. **Accept explicit resets and document the heuristic fallback.** The adapter that owns a meter should emit a reset event when it knows the meter restarted. Where it does not, the aggregator may apply HA's documented drop threshold [2], but it must mark the aggregate as heuristic so a wrong number is auditable rather than silent.

8. **Distinguish "no data" from "no change".** HA needs `recorder_runs` and `closed_incorrect` to tell a gap from a quiet period [7]. A Totem query answer should include coverage: which ranges exist, which tier served them, and where the holes are. A recorded clock heartbeat makes an outage visible instead of indistinguishable from silence.

9. **Define late and out-of-order behaviour.** Aggregates should carry a revision and a watermark, and a rollup should re-emit a window when a late event arrives inside an allowed lateness window. InfluxDB's continuous queries only look at recent data unless a `FOR` clause extends the window [20]; late data is a policy to write down, not an edge case.

10. **Bound the write path and declare the overflow policy.** Batch appends, expose high and low water marks, and on overflow drop raw first, keep aggregates, and emit `history.overflow@1`. HA's open event-flood issue, with a reported 1.5M backlog and a wedged writer, is what an unbounded queue looks like from outside [12]. Grant-level rate limits on chatty adapters are the other half.

11. **Retention is configuration; deletion is a grant.** The manifest declares the maximum retention the adapter will honour, and its config lists per-tier windows. Only a principal with an explicit forget grant can delete history early, and ephemeral schemas never reach storage.

12. **Ship a default historian, but keep it ordinary, and allow several.** A default install can ship a storage adapter with rolling retention: raw for days, five-minute aggregates for weeks, hourly aggregates indefinitely [1][3][8]. Removing it must leave a working real-time system, with history queries answered by `request.rejected: no_route` rather than a crash. Two historians, local and remote, can subscribe to the same routes; a query should fan out, merge by coverage and event id, and say which source answered. HA has one recorder and no way to ask a second [1].

## Open questions

1. **What are the default retention windows?** Options: HA-like (raw 10 days, hourly forever), a middle tier (raw 7 days, 5-minute 30 days, hourly forever), or nothing. I recommend the middle option: it bounds the largest tier while keeping a month of detail. This is a product decision.

2. **Where do metric semantics live?** Schema annotations, a separate `metric@1` descriptor event, or a per-thing property. Annotations are simplest and survive a schema bump; descriptors add a lookup. I recommend annotations for v1.

3. **What happens to the files when a storage adapter is removed?** Leave them and require an explicit forget, delete them with the adapter, or ask. I recommend leaving them: silent deletion is the worst surprise.

4. **Is audit a separate adapter?** Principle 10 asks for an audit trail, and an audit log with rolling retention defeats its purpose. I recommend a small append-only audit adapter with no expiry, separate from telemetry.

5. **Do aggregates have to be recomputable forever?** Only if raw or intermediate data is kept long enough; the alternative is to declare the hourly tier authoritative once raw expires. I recommend stating that boundary per tier rather than implying full recomputability.

## Sources

1. https://www.home-assistant.io/integrations/recorder/ — Home Assistant, Recorder integration (docs 2026.11.3, read 2026-12-01)
2. https://developers.home-assistant.io/docs/core/entity/sensor/ — Home Assistant developer docs, Sensor entity (read 2026-12-01)
3. https://www.home-assistant.io/docs/configuration/long-term-statistics/ — Home Assistant, Long-term statistics (read 2026-12-01)
4. https://www.home-assistant.io/docs/energy/ — Home Assistant, Home energy management (read 2026-12-01)
5. https://www.home-assistant.io/docs/energy/electricity-grid/ — Home Assistant, Electricity grid (read 2026-12-01)
6. https://www.home-assistant.io/actions/recorder.purge/ — Home Assistant, Purge Recorder database action (read 2026-12-01)
7. https://contributors.home-assistant.io/data/reference/database-schema/ — Home Assistant Contributors, Database schema, version 53, updated 2026-10-12
8. https://contributors.home-assistant.io/data/reference/statistics/ — Home Assistant Contributors, Statistics, updated 2026-10-12
9. https://contributors.home-assistant.io/data/reference/data-model/ — Home Assistant Contributors, The data model, updated 2026-10-12
10. https://github.com/home-assistant/core/issues/115765 — Database corruption during purge, opened 2024-04-17
11. https://github.com/home-assistant/core/issues/109343 — Unclean shutdown scenarios and SQLite validation, opened 2024-02-02
12. https://github.com/home-assistant/core/issues/179702 — Recorder ignores max_backlog under event flood, opened 2026-08-21
13. https://github.com/home-assistant/core/issues/180041 — Recorder never retries after losing an established database connection, opened 2026-08-24
14. https://github.com/home-assistant/core/issues/187903 — Nightly PurgeTask fails with SQLite foreign key constraint, opened 2026-10-21
15. https://prometheus.io/docs/prometheus/latest/storage/ — Prometheus, Storage (read 2026-12-01)
16. https://github.com/prometheus/prometheus/blob/main/tsdb/docs/format/chunks.md — Prometheus TSDB chunks disk format
17. https://github.com/prometheus/prometheus/blob/main/tsdb/docs/format/index.md — Prometheus TSDB index disk format
18. https://docs.influxdata.com/influxdb/v1/concepts/storage_engine/ — InfluxDB 1.x, storage engine and TSM
19. https://docs.influxdata.com/influxdb/v1/concepts/insights_tradeoffs/ — InfluxDB 1.x, design insights and tradeoffs
20. https://docs.influxdata.com/influxdb/v1/guides/downsample_and_retain/ — InfluxDB 1.x, downsample and retain data
21. https://docs.influxdata.com/influxdb3/core/reference/internals/durability/ — InfluxDB 3 Core, data durability
22. https://docs.influxdata.com/influxdb3/core/reference/internals/data-retention/ — InfluxDB 3 Core, data retention
23. https://docs.timescale.com/use-timescale/latest/hypertables/ — TimescaleDB, hypertables
24. https://docs.timescale.com/use-timescale/latest/continuous-aggregates/ — TimescaleDB, continuous aggregates
25. https://docs.timescale.com/use-timescale/latest/data-retention/ — TimescaleDB, data retention
26. https://docs.timescale.com/use-timescale/latest/hypercore/ — TimescaleDB, hypercore
27. https://docs.victoriametrics.com/victoriametrics/single-server-victoriametrics/ — VictoriaMetrics, single-node version
