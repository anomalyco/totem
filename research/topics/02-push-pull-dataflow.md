# Push vs pull data flow across home automation and monitoring systems

## Summary

- Push and pull describe who decides when data is read, not which way data travels. Zabbix active checks are configured on the server, but the agent fetches its item list and sends values on its own schedule [6][8].
- Platforms that support both collapse them into one internal path: a Home Assistant entity writes state from either a coordinator poll or a push callback [3], and Zabbix stores an item value whether the server asked, the agent sent it, or a third party trapped it [7][9].
- The mode is normally a fixed property of the integration or trigger, set by what the provider's API supports: Home Assistant's `iot_class`, Zapier's trigger type [1][17].
- The two modes fail differently. A missed pull is evidence that a target is gone; a push that stops is ambiguous until something else declares it stale [10][12][13].
- The hard shared problems are event identity, cursors, occurrence versus observation time, coalescing, availability and missed runs. The transport is the easy part.

## How it works

### Home Assistant: a declared IoT class and one coordinator

Home Assistant makes the mode part of an integration's manifest. `iot_class` is required for every integration that connects to something, and has six values [1]:

| Value | Meaning |
| --- | --- |
| `local_polling` | Talks directly to the device and asks for updates at an interval |
| `local_push` | Talks directly to the device, which tells Home Assistant when something changes |
| `cloud_polling` | Goes through the cloud and asks for updates at an interval |
| `cloud_push` | Goes through the cloud, which tells Home Assistant when something changes |
| `assumed_state` | Home Assistant cannot get the state, so it assumes the state of the last command |
| `calculated` | Does not talk to anything; it calculates its result |

The field is metadata for users as much as for code: it tells them whether an integration keeps working without internet, and whether updates arrive immediately or at the next poll [2]. It does not switch the runtime path; the integration still implements whichever path its API allows.

At runtime, the developer docs put the choice simply: push means you subscribe and the API tells you when something changes; poll means you ask at an interval and changes show up at the next poll. "Use push when the API supports it," and set `iot_class` to match [3].

Polling has two shapes. If each entity has its own endpoint, the entity's `async_update` is called on the platform's `SCAN_INTERVAL` while `should_poll` is true, which is the default [3]. If many entities share one endpoint, a `DataUpdateCoordinator` performs one request for all of them [3]. The coordinator is more than a timer: it handles errors, retries at the next interval (or after a `retry_after` hint), and marks entities unavailable when updates fail [3]. It only polls while at least one entity listens, and with `always_update=False` it calls listeners only when the data actually changed [3].

Push fits the same coordinator. Leave out `update_interval` so it never polls, and call `async_set_updated_data` when data arrives; if the coordinator also polls, that call resets the time to the next poll [3]. Without a coordinator, an entity subscribes in `async_added_to_hass` and unsubscribes when removed, because entities can be disabled; it sets `should_poll` false and writes its own state [3].

The quality scale makes the timing a developer decision rather than a user setting: a polling integration must choose an interval that fits its data, and must not put a polling-interval field in the config flow. The rule's rationale is that "in an ideal world, every device would push its updates", and that asking too often wastes resources and can get users rate limited; users who really need another interval can drive updates from an automation [4].

Home Assistant also separates its recorded event bus from the dispatcher's in-memory signals [5], a useful precedent: public history and internal fan-out are different concerns.

### Zabbix: one item, three directions

Zabbix decides direction per item type, not per host or integration. A passive check is a request from the server or proxy to the agent, which returns the value; passive checks run asynchronously, and one poller can have up to 1,000 checks in flight (`MaxConcurrentChecksPerPoller`) [7]. An active check is the reverse: the agent retrieves the list of items it should collect from the server, collects them, and periodically sends new values without waiting to be asked [6]. The agent refreshes that item list every 5 seconds by default, and retries after 60 seconds if a refresh fails [8].

A third shape bypasses agents entirely: a trapper item accepts values sent by the Zabbix sender utility or the `history.push` API, and the item must be of type "Zabbix trapper", or an HTTP agent item with trapping enabled. Trapper items accept connections only from the addresses in their allowed-hosts setting, which defaults to loopback [9].

All three end in the same place: an item value with a timestamp, preprocessed and stored the same way. What changes is who opens the connection and who owns the schedule. Passive checks require the server to reach the agent; active checks require the agent to reach the server [6][7]. That reachability difference is why agents behind NAT are usually run in active mode. The Zabbix pages describe the connection direction but do not discuss NAT, so the NAT consequence is an inference, not a documented claim.

Configuration stays central in active mode too: the agent asks the server what to collect [6]. That is a useful separation for Totem: the definition of what to collect can stay central while the adapter owns when and how it reads.

### Prometheus: pull is the design, push is an exception with costs

Prometheus pulls over HTTP and gives three reasons: extra monitoring instances can be started when needed, target downtime is more reliably visible, and a target's health can be inspected by hand. The FAQ calls pulling "slightly better than pushing" but not decisive, and points push cases at the Pushgateway [10].

The Pushgateway exists for jobs that cannot be scraped, mainly short-lived, service-level batch jobs [11]. The docs are explicit that it is a limited tool: with many instances behind one gateway it becomes a single point of failure and a bottleneck; you lose Prometheus's per-scrape `up` metric; and the gateway never forgets a series, so metrics for a removed instance stay visible until someone deletes them. Pull has the opposite property: when an instance disappears, its metrics disappear with it [12].

Prometheus encodes that in its query semantics. When a target scrape stops returning a series, the series is marked stale soon after the target is removed, and queries stop returning a value for it. Exporters that attach their own timestamps get different behaviour: their series keep the last value for five minutes by default before disappearing [13]. Pull therefore defines absence; push leaves a last known value that has to be aged out by policy.

### Telegraf: two input interfaces, one metric pipeline

Telegraf's agent collects every input plugin on an interval, 10 seconds by default, with an optional per-plugin override; `round_interval` aligns collection to clock boundaries and `collection_jitter` spreads plugins out so they do not all query the same resource at once [14][16]. Outputs flush on their own interval, also 10 seconds by default [14].

The exception is the service input. A normal plugin gathers metrics determined by the interval; a service plugin starts a service and waits for metrics or events to arrive, and the interval may not apply to it at all [16]. The Telegraf developer docs describe service inputs as background services, name the statsd plugin as an example, and advise avoiding them unless a regular plugin cannot do the job [15]. The HTTP listener is one: it has existed since Telegraf 1.9.0 and listens for metrics posted in any supported format [16].

So Telegraf keeps two plugin interfaces, scheduled collectors and listeners, but one metric pipeline behind them. The mode is a property of the plugin, not of the pipeline or the output.

### Zapier and n8n: the mode becomes a product surface

Zapier names two trigger types. Polling triggers ask the app periodically and deduplicate by unique ID; instant triggers receive a webhook. The type is fixed by the app's API and cannot be changed by the user, and most triggers poll. The interval depends on the plan: 15 minutes on Free, 2 on Professional, 1 on Team and Enterprise [17]. Zapier's integration docs put the range at 1 to 15 minutes and describe the REST Hook alternative: a subscribe call with a unique target URL per active Zap, an unsubscribe call when the Zap stops, and automatic resubscription when the response carries an expiry date [18][19].

n8n exposes the split in its node taxonomy. Trigger nodes are grouped as Webhook ("listen for events and trigger workflows in real time"), Polling ("for services that don't support webhooks ... periodically check for new data"), and Others (message queues, IMAP, schedule) [20]. Polling nodes take a Poll Times setting with hourly, daily, weekly, monthly, every-X and custom cron modes [22]. The Gmail trigger shows the backlog problem: 10 emails per poll by default, 50 at most, with the rest queued for the next cycle [21]. Webhook payloads are capped at 16 MB [23]. The Schedule Trigger defines missed-run behaviour: discard by default, run the most recent, or run the most recent per rule, with a grace period (from n8n 2.36; durable scheduler by default from 2.45) [24].

The contrast is instructive. Zapier presents the trigger type as fixed metadata and marks instant triggers with a lightning icon [17]. n8n puts "Polling" in its node taxonomy, so the mechanism is visible at the point where the user chooses an event [20]. Neither is wrong, but both make the user think about the mechanism, which is what principle 5 wants flows to avoid.

### Comparison

| System | Unit that chooses the mode | Shapes | Who times the read | Staleness or duplicate handling |
| --- | --- | --- | --- | --- |
| Home Assistant | Integration (`iot_class`) | Poll, push | Home Assistant timer, or the device | Failed update marks entities unavailable; `always_update=False` suppresses unchanged data [3] |
| Zabbix | Item type | Passive, active, trapper | Server, agent, or sender | Values enter one item pipeline; pushed values with duplicate nanosecond timestamps are rejected [6][9] |
| Prometheus | Target/job | Scrape, Pushgateway | Prometheus, or the pusher | `up` per scrape; series marked stale when a target disappears; Pushgateway retains forever [12][13] |
| Telegraf | Input plugin | Interval collector, service input | Telegraf, or the sender | Staleness handling unverified; interval and service semantics are documented [14][16] |
| Zapier | Trigger | Polling, instant | Zapier, or the app | Dedup by unique ID; plan-based interval [17] |
| n8n | Node type | Webhook, polling, other | n8n, or the service | Gmail queues overflow to the next poll; missed schedules have an explicit policy [21][24] |

### What the systems agree on

1. One internal path. None of these systems has separate storage or evaluation paths for pushed and pulled data.
2. The mode is a property of the source, not of the consumer. Home Assistant and Zapier fix it at integration or trigger level; Zabbix exposes it per item because the two directions need different reachability [1][6][17].
3. Polling needs change detection or a cursor; push needs a subscription lifecycle. The coordinator's `always_update`, Zapier's ID dedup and Prometheus's staleness rules are versions of the same bookkeeping.
4. Absence needs an explicit signal. Pull gets it from a failed request; push has to manufacture it.
5. Timing belongs to the integration. Home Assistant explicitly refuses to put the interval in the config flow [4], and Zapier prices the interval by plan [17].

## What it means for Totem

Principle 5 says push or pull must not matter, and that an outbound poll producing inbound data is just another adapter. The research supports that, with one clarification: push and pull are not two kinds of adapter. They are two ways of triggering the same adapter read.

| Ingress shape | Who decides when | What the adapter does | What it must report on failure |
| --- | --- | --- | --- |
| Scheduled read | Totem's timer | Read from a cursor, diff or page, emit events | Read failed; data is stale |
| Inbound request | The provider | Verify, acknowledge quickly, map the request to events | Bad signature, backlog, dropped request |
| Long-lived subscription | The provider, after connect | Connect, resubscribe, heartbeat, emit events | Disconnected, gap, missed messages |
| Manual read | A client or agent | The same cursor read as the timer path | Same as scheduled read |

The adapter is the only component that knows which row it is in. Flows subscribe to the adapter's output and see events, not modes. A provider that adds webhooks later can move from row one to row two or three without a flow changing, which is the property principle 5 is really asking for.

**Events need two timestamps.** One source may return only the current state; another may return a batch of past transactions. If Totem records only when it noticed, a flow cannot order a batch correctly or explain why it acted late. An event should carry `occurred_at` (the provider's time, when it gives one) and `observed_at` (when Totem learned of it), plus a stable `id` and a per-adapter `sequence`. Flows order by occurrence; storage can index by observation.

**Cursors are the adapter's memory.** A poll that produces inbound data has to know what it has already seen, or every poll becomes a duplicate. Zapier's ID dedup and Home Assistant's `always_update` are two answers to this; Prometheus sidesteps the question by storing timestamped samples of a level and marking them stale [3][13][17]. In Totem the answer belongs in the adapter: a read that takes a cursor and returns events plus a new cursor, with the first call and a resume after downtime using the same path.

**Availability is an event, not an absence.** This is where push and pull genuinely differ. A failed poll is a fact the adapter can emit; a push channel that goes quiet is not. Home Assistant marks entities unavailable when a coordinator update fails [3], and Prometheus marks series stale when a target disappears [13]. If Totem leaves silence uninterpreted, every flow that cares about freshness has to know whether its source pushes or polls, which breaks principle 5. The adapter must emit availability, `up`, `down` or `stale` with a reason, on its own policy, and flows should be able to trigger on that like any other event.

**Things carry freshness; flows do not.** A thing's `last_seen`, `availability` and expected cadence are properties of the thing and its adapter. A sleeping car and an unplugged light are both unavailable, but the adapter knows which is normal. Keeping that on the thing lets a dashboard or an agent ask whether something is fresh without knowing the transport.

**Stacking keeps the mode at the edge.** A Hue adapter may own a bridge adapter that holds one local push connection, with one adapter per light on top. The bridge normalises whatever the radio does into events; the light adapters expose things and commands; the flow sees neither. Mode is per adapter instance, so a bridge can push while a child is polled, as long as each adapter emits the same event shape.

**The API has the same shape.** A client that asks for events since a cursor is polling; a client subscribed over a WebSocket is receiving push. Both are views over the same stream [5]. Separate semantics for poll endpoints and push endpoints would reintroduce the distinction at the API layer, one level above where principle 5 removed it.

**Keep the declaration, lose the branch.** Home Assistant's `iot_class` is genuinely useful to users: it says whether the integration needs the cloud and whether updates are immediate [2]. Totem should keep equivalent metadata, local or cloud, expected cadence, whether a provider supports instant delivery, for permissions, UI and diagnostics. It must not become a branch in the flow engine or a field a flow can test.

## Design implications

1. **Define one ingress contract: several triggers, one output.** An adapter's read produces a batch of events, whether a timer, an inbound request or a subscription message invoked it. The flow engine never sees a poll node, a webhook node or a subscription node; it sees adapter outputs.

2. **Put scheduling in adapter configuration, with provider defaults.** Interval, jitter, timeout, backoff, maximum in-flight requests and a retry ceiling belong to the adapter instance. Home Assistant's quality rule treats the interval as the developer's choice for the majority of users, not a config-flow field [4]; Telegraf adds jitter so many plugins do not hit one resource together [14]. Flows should not be able to set a poll interval, because that would make the flow depend on the mode.

3. **Make reads cursor-based, idempotent and resumable.** A read that takes a cursor and returns events plus the next cursor handles bootstrap, normal polling and resume after downtime with one code path. On resume, do one catch-up read from the saved cursor rather than replaying every missed interval; if the provider cannot backfill, emit a `gap` event so downstream flows can choose a safe action.

4. **Give every event an identity and two times.** Require a provider ID when one exists, otherwise a deterministic key plus a version, and carry `occurred_at` and `observed_at`. Deliver at least once and make deduplication the consumer's job as well as the adapter's. Webhook retries and overlapping polls both produce duplicates; neither can be made exactly-once across a network.

5. **Make availability first-class and adapter-owned.** Define `up`, `down` and `stale` events with a reason, emitted after a configurable number of failures, a heartbeat timeout, or a closed subscription. Do not let flows infer liveness from silence, and do not let the core guess: only the adapter knows whether a device is asleep, a cloud API is rate limiting, or a webhook subscription expired.

6. **Treat a push subscription as a resource with a lifecycle.** Subscribe once per adapter instance, not once per flow, and fan the events out internally; otherwise two flows watching the same doorbell create two provider subscriptions. Support renewal and expiry (Zapier's `expiration_date` handling is the model [19]), signature verification, a fast acknowledgement, and a bounded queue with an explicit drop or coalesce policy.

7. **Emit change events by default, and let storage ask for samples.** A poll that returns the same value did not produce an event worth waking a flow for, but a storage adapter may still want a regular sample. Default to change-only events plus a low-rate heartbeat, with an adapter capability for "emit every observation". Document that polling is lossy between reads, and let adapters that can list history, such as messages, transactions or monitoring history, backfill every change rather than only the latest state.

8. **Expose mode as metadata, never as a flow input.** Adapter metadata should say local or cloud, instant or interval, expected cadence and last success, for the UI, permissions and debugging. The acceptance test is simple: changing an adapter from poll to push, or the reverse, must not require editing any flow.

## Open questions

1. **Change-only or every observation?** Options: (a) change-only plus a heartbeat event; (b) an event for every observation; (c) adapter-declared, defaulting to change-only. Recommendation: (a), because an unchanged reading is not something that happened, and a one-second poll would otherwise flood the stream. This needs a decision because principle 3 can be read as "every observation is an event".

2. **Where does adapter cursor state live if the core stores nothing?** Options: (a) a narrow key-value state API backed by whichever storage adapter is installed, with an in-memory fallback; (b) each adapter persists its own state outside the core; (c) re-derive cursors from the event log. Recommendation: (a). It keeps principle 8 intact while giving every poll adapter the same primitive, but it does mean the core exposes a state facility that is not itself an adapter.

3. **Is the scheduler a core primitive or an adapter?** Options: (a) a core clock and timer facility available to all adapters; (b) a scheduler adapter that other adapters depend on; (c) each adapter runs its own timer. Recommendation: (a), because scheduling is not a data source and making it an adapter creates a privileged dependency for every poll adapter. This sits awkwardly with principle 1 and should be settled before implementation.

4. **How do inbound webhooks reach a Totem behind a home router?** Options: (a) a built-in ingress adapter with a relay or tunnel, off by default; (b) require the user to provide a reverse proxy or public URL; (c) support only outbound connections and subscriptions. Recommendation: (a) with pluggable transports, because webhook-only providers otherwise cannot be used at all in the common deployment.

5. **Can one adapter instance use more than one ingress shape at once?** Options: (a) one mode per adapter instance; (b) a preferred mode with fallback, such as local push with cloud poll when away; (c) arbitrary combinations. Recommendation: (b). A provider may offer both a local and a cloud path, and the adapter is the right place to hide the failover, but the contract needs to say which events are authoritative when both paths deliver.

6. **Should the core enforce a freshness contract?** Options: (a) the adapter declares expected cadence and the core watchdog emits `stale`; (b) the adapter alone decides; (c) flows set their own timers. Recommendation: (a) with the adapter able to override, because it gives users and agents one consistent answer to whether something is current without teaching every flow about transport.

## Sources

1. Home Assistant, "The integration manifest" — https://contributors.home-assistant.io/core/integrations/manifest/
2. Home Assistant, "IoT class" glossary — https://contributors.home-assistant.io/glossary/iot-class/ (last updated 2026-10-12)
3. Home Assistant, "Fetching data" — https://contributors.home-assistant.io/core/integrations/fetching-data/ (last updated 2026-11-13)
4. Home Assistant, "Poll at an appropriate interval" — https://contributors.home-assistant.io/core/quality-scale/appropriate-polling/ (last updated 2026-10-12)
5. Home Assistant, "The event bus" — https://contributors.home-assistant.io/core/internals/events/ (last updated 2026-10-23)
6. Zabbix 8.0, "Zabbix agent" — https://www.zabbix.com/documentation/current/en/manual/concepts/agent
7. Zabbix 8.0, "Passive and active check protocols" — https://www.zabbix.com/documentation/current/en/manual/concepts/agent/active_passive_protocol
8. Zabbix 8.0, "Zabbix agent configuration" — https://www.zabbix.com/documentation/current/en/manual/concepts/agent/agentd_params
9. Zabbix 8.0, "Zabbix trapper" — https://www.zabbix.com/documentation/current/en/manual/config/items/itemtypes/trapper
10. Prometheus, "Frequently asked questions" — https://prometheus.io/docs/introduction/faq/
11. Prometheus, "Pushing metrics" — https://prometheus.io/docs/instrumenting/pushing/
12. Prometheus, "When to use the Pushgateway" — https://prometheus.io/docs/practices/pushing/
13. Prometheus, "Querying basics: staleness" — https://prometheus.io/docs/prometheus/latest/querying/basics/
14. Telegraf, "Telegraf agent settings" — https://docs.influxdata.com/telegraf/v1/configuration/agent/
15. Telegraf, "Input plugins" developer doc — https://raw.githubusercontent.com/influxdata/telegraf/master/docs/INPUTS.md
16. Telegraf, "HTTP Listener v2 input plugin" — https://raw.githubusercontent.com/influxdata/telegraf/master/plugins/inputs/http_listener_v2/README.md
17. Zapier, "How Classic Zap triggers work" — https://help.zapier.com/hc/en-us/articles/8496244568589-How-Classic-Zap-triggers-work (updated 2026-12-01)
18. Zapier, "Zapier integration triggers: polling and REST Hook implementation" — https://docs.zapier.com/integrations/build/trigger
19. Zapier, "REST Hook trigger implementation guide" — https://docs.zapier.com/integrations/build/hook-trigger
20. n8n, "Choose a node type" — https://docs.n8n.io/connect/create-nodes/plan-your-node/choose-a-node-type
21. n8n, "Gmail Trigger" — https://docs.n8n.io/integrations/builtin/trigger-nodes/n8n-nodes-base.gmailtrigger
22. n8n, "Gmail Trigger poll mode options" — https://docs.n8n.io/integrations/builtin/trigger-nodes/n8n-nodes-base.gmailtrigger/poll-mode-options
23. n8n, "Webhook" — https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.webhook
24. n8n, "Schedule Trigger" — https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.scheduletrigger
