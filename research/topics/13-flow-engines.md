# Flow and automation engines

## Summary

- Zapier, IFTTT, n8n, Node-RED, Huginn and Home Assistant all reduce to a trigger that selects events, a list of steps that act, and some record of what happened. They differ in where state lives and how much of the record survives.
- Zapier and IFTTT define newness with a per-item identity key supplied by the source, so the workflow only ever sees "a new item". That is the shape principle 5 asks for.
- n8n has the most complete run record (per-step data, error envelope, retry lineage, published versions); Huginn the best dry-run and health model; Home Assistant the clearest concurrency vocabulary and the best bounded trace.
- Node-RED is the counter-example: messages are transient, context is mutable global state, and nothing records a run.
- For Totem, a run should be its own event stream (`flow.run.started@1`, `flow.step.ended@1`, `flow.run.ended@1`) projected by a storage adapter, with triggers, conditions, steps, concurrency policy and error route held as data.

## How it works

All six engines are described in their own vocabulary. Pages were read in December 2026; plan-dependent behaviour is noted where it matters.

### Zapier

A Zap has exactly one trigger and one or more actions [1][3]. The trigger is either a polling trigger or a REST Hook ("instant") trigger [1]. Polling checks the endpoint every 1 to 15 minutes per active Zap, depending on the plan [1], and only the first page of results is read, so the endpoint must return newest-first [2].

On first enable, Zapier calls the endpoint, caches the primary key of every item it sees, and then fires only on unseen keys; the cache is cleared when the Zap is turned off [2]. The default primary key is the `id` field, and an "updated item" trigger is expected to combine the record id with an update timestamp so each update is a new key [2]. REST Hook triggers invert the direction: Zapier subscribes a per-Zap webhook URL with the app, which posts each event to it [1].

Actions are create, search or delete; a create returns the created record's fields, a search returns an array whose first item is used, and delete is discouraged [3].

The current run model is documented for Next Gen Zaps, which Zapier labels open beta on all plans [4]. A run records a status (Initialized, Running, Success, Failed, Canceled, Held), a run type (live or test), the version it started on, the input, the operations with per-step status (Pending, Completed, Failed, Exhausted, Expired) and attempt counts, and the output [4]. A run stays on the version it started on, while a re-run uses the version that is live now [4]. A held run pauses on a fixable precondition such as an expired connection, does not consume tasks while held, and resumes where it stopped [4]. Run history is kept for 60 days [5], and Next Gen Zaps cannot limit a workflow to one run at a time, so close triggers can overlap and repeat an action [5].

### n8n

A workflow is a collection of connected nodes, and an execution is one run of it [6][7]. Manual runs are for building; production runs need a trigger node and a published version, and only production runs count against paid quotas [8]. Data between nodes is an array of items, each `{ json, binary }`, processed item by item [9], which makes every step a batch operator.

Credentials are stored outside the workflow and selected by reference; a fixed credential is shared by everyone who runs the workflow, while an enterprise-only end-user mode uses the triggering user's credential [13].

An execution is a stored record with a status; the pruning documentation names `new`, `running` and `waiting` as unfinished and therefore not prunable [14]. By default n8n prunes finished executions older than 336 hours (14 days) or beyond 10,000 executions, never prunes annotated executions, and can be set to save only failures or skip manual runs [14]. Larger installations use queue mode: a main instance receives triggers, Redis holds the execution queue, and workers execute [16].

Flow logic is nodes: IF and Switch for branching, Merge, Loop Over Items, Wait, Execute Sub-workflow, Stop And Error [10]. The Wait node pauses an execution and resumes it later with the same data, after a duration or when a webhook fires [11]. Errors go to an optional per-workflow error workflow, starting with an Error Trigger, that receives the failed execution's id, URL, `retryOf`, error message and stack, last node executed, and mode [12]. Workflows auto-save to draft versions; publishing locks production to one version, and production executions use it until the next publish [15].

### Node-RED

A node has at most one input port and as many outputs as needed, and runs when a message arrives or an external event fires [18]. A configuration node holds shared settings such as an MQTT broker and lives outside the workspace [18]. A flow is a tab [18]. A subflow collapses a selection into one reusable node in the palette, takes at most one input, and cannot contain itself [21].

Messages are plain JavaScript objects with a conventional `payload` and a runtime-added `_msgid` used to trace a message through a flow [19]. Context is the escape hatch from messages: values scoped to a node, a flow or globally, in memory by default or in a filesystem or custom store [20]. A subflow's flow context is its own, with `$parent.` reaching the enclosing flow [20]. Global mutable context is the clearest thing Totem should not copy: state that no schema describes and no event records.

Errors are uncatchable (logged only) or catchable (reported to the runtime); a Catch node receives the message with an `error` object naming the message and source node, scoped to its tab by default [22]. The Debug sidebar shows messages passed to Debug nodes [23]. The runtime persists the flow definition in `flowFile` (default `flows_<hostname>.json`) [24] and context only when a store is configured [20]. I found no execution-history feature in the user guide (unverified beyond the pages read); the sidebar shows messages in flight, not a run record.

### Huginn

Huginn's agents create and consume events, propagating them along a directed graph [26]. An agent has a type, JSON options, an optional schedule, and a `receive` method handed an array of incoming events; agents that cannot receive or create events declare so [27]. A scheduled agent gets a `check` call on a fixed cadence, from one minute to one week, an hourly slot, or never [27]. Agents create events with a payload, keep a persistent memory map between runs, and write logs that can point at the inbound or outbound event they concern [27].

The data model is agent → event → agent. Sources and receivers are link records, so the graph is explicit rather than topic-based, and each agent keeps its events for a configured period before they expire [28]. The model also carries a per-agent event cursor, `last_checked_event_id` [28].

Two features are worth stealing. A dry run executes the agent on a read-only copy: events and logs are collected instead of saved, the editor shows them with the resulting memory, and the agent can check `dry_run?` to skip external side effects [27]. Health is computed from recency: `working?` compares the last event or last receive against an expected period and recent errors [27].

### IFTTT

An Applet connects two or more services and is composed of a trigger, optional queries and one or more actions; the trigger starts it, queries fetch extra conditions, and actions are the result of a run [30]. A Filter is JavaScript after the trigger and queries but before any delay or action; it can change action fields and skip actions with a message recorded in the Applet's activity feed [32]. That feed is the closest IFTTT gets to a run log; its retention is not documented (unverified).

The Service API sets the polling contract: IFTTT polls each trigger endpoint about once an hour per Applet, expects the 50 most recent items by default, and requires every item to carry each trigger field, a unique identifier that prevents an Applet firing twice on the same item, and a Unix timestamp, in descending order [31]. A service needing realtime behaviour must use the Realtime API instead [31].

### Home Assistant

An automation has at least a trigger and an action, optionally conditions [33]. Each trigger can carry an id; if omitted, Home Assistant uses its position in the list, and the id is what a "triggered by" condition or a later action tests [39]. Every automation and script has a mode: `single` (default; a second start is refused and logged), `restart` (stop the current run and start over), `queued` (FIFO after the current runs) or `parallel` (start immediately) [34]. `queued` and `parallel` take a `max` (default 10, minimum 2), and `max_exceeded` sets the log level, including `silent` [34]. Scripts add typed `fields`, `variables`, a `sequence`, the same mode and max options, and a `current` attribute counting runs in flight [36].

A trace is recorded for every run: trigger, each condition's result, each action, the variables each step changed, and a timeline [35]. Home Assistant keeps the last 5 traces per automation by default, configurable with `trace: stored_traces`; triggers that noticed a change but did not start the automation produce separate "Did not trigger" traces; traces survive a clean restart but are lost if it stops unexpectedly; and a YAML automation without an `id` has no traces [35]. Blueprints are parameterised automations, scripts or template configurations with typed inputs and UI selectors, referenced with `!input` [37][38], and an automation built from one inherits it and picks up changes on the next reload [37].

Context is the closest existing model to a causal envelope. Every event and state change carries `id`, `user_id` and `parent_id`, and an automation creates its own context with the trigger's context as parent, so its actions are not attributed to the triggering user's permissions [40]. Home Assistant documents no built-in way to look up the original cause of a context in automations or templates [40] — the gap Totem's `caused_by` chain should close.

### Side by side

Blank cells mean the pages read do not document the behaviour.

| Engine | Unit | Trigger | What survives a run | Dedupe | Concurrency | Licence |
| --- | --- | --- | --- | --- | --- | --- |
| Zapier | Zap | polling every 1–15 min, or REST Hook [1] | run and per-step status, 60 days [4][5] | source primary key, cached per Zap [2] | none [5] | hosted service |
| n8n | workflow of nodes | trigger node plus published version [8] | execution row and per-step data [14] | — | queue workers [16] | Sustainable Use [17] |
| Node-RED | nodes in a tab | input nodes or external events [18] | nothing by default; Debug sidebar only [23] | — | — | Apache-2.0 [25] |
| Huginn | agent | schedule or incoming events [27] | events until expiry, agent logs [27][28] | per-agent event cursor [28] | — | MIT [29] |
| IFTTT | Applet | poll about hourly, or Realtime API [31] | activity feed [32] | item unique identifier [31] | — | hosted service |
| Home Assistant | automation or script | trigger platform [33][39] | last 5 traces by default [35] | — | single, restart, queued, parallel [34] | Apache-2.0 [41] |

Four engines publish source: n8n under the Sustainable Use License, source-available with restrictions on commercial use and redistribution [17]; Node-RED and Home Assistant under Apache-2.0 [25][41]; Huginn under MIT [29]. Zapier and IFTTT are hosted.

## What it means for Totem

Strip the brands and every engine above is a trigger compiler, a step interpreter and a log. Totem has the primitives for all three: a trigger is a route, a step is a request event, and the log is a projection over events. The engines supply the shape of the data in between.

**Triggers belong to routes, not flows.** Zapier polls once per active Zap [1] and IFTTT once per Applet [31], because each workflow registers its own trigger. Totem's routes are standing subscriptions, so one adapter can poll a feed once and emit an event many flows receive. That argues for keeping the cursor and item identity in the source adapter and letting flows subscribe. A flow then never learns whether its input was pushed or polled, which is exactly principle 5.

**A flow is a thing and a principal.** A flow needs a path, schemas, a definition and a grant set, like any other adapter or thing. Home Assistant's context model is the precedent: an automation gets its own context with the trigger as parent, so an action is not performed with the triggering user's authority [40]. Totem should go further and check each step's request against the flow's own grants, not the trigger's or the author's. That is what makes an LLM-authored flow safe: it can only ask for what the flow was granted, and every request carries `llm_derived` provenance.

**A run is an event stream, not a row.** n8n stores an execution record with per-node data [14], Zapier a run with per-step statuses [4], Home Assistant a bounded trace [35]. In Totem the only durable thing should be events; a run record is what a storage adapter projects from them. That keeps principle 8 intact and lets MCP or a dashboard read runs through the same API as everything else.

**What to copy, and what not to.**

| Engine | Borrow | Do not copy |
| --- | --- | --- |
| Zapier | per-step status vocabulary, held runs, runs pinned to a version [4] | implicit first-run backfill, per-flow polling [1][2] |
| n8n | per-step input and output, error envelope, publish-then-run versions, queue workers [12][14][15][16] | array-of-items as the unit every step sees [9] |
| Node-RED | subflows as reusable single-input units, `_msgid` as a trace handle [19][21] | global mutable context [20] |
| Huginn | dry runs that collect instead of send, health from expected cadence [27] | agent-to-agent links as the only wiring [28] |
| IFTTT | the item contract: key, timestamp, descending order [31] | embedded JavaScript as the condition language [32] |
| Home Assistant | modes and max, trigger ids, typed blueprint inputs, context parenting [34][39][40][37] | template inheritance at reload [37] |

Blueprint inheritance lets an automation change behaviour without its owner editing it [37] — convenient for a dashboard, wrong for an audit trail.

## Design implications

1. **Make `flow.definition@1` the only flow format.** A definition holds: stable id, immutable version, name, description, declared inputs (schema refs), `triggers[]`, `steps[]`, `policy` (mode, max, max_exceeded), an optional `on_error` flow reference, and a retention hint. It compiles to routes on load and fails to load if a referenced schema is unknown. The definition is a thing at `/flows/<name>`.

2. **Give every trigger an id, a route, a predicate, a dedupe expression and a start policy.** The id follows Home Assistant's model, so a later condition or step can test which trigger fired [39]. `start: now | backfill` makes Zapier's first-run cache an explicit choice instead of a hidden behaviour [2]. The trigger emits `flow.triggered@1` carrying the source event id and trigger id.

3. **Keep cursors in the source adapter; allow a trigger-level dedupe key as a safety net.** A polled source should emit a shared `item@1` schema with `key`, `occurred_at` and the provider payload, and keep its own cursor; Huginn keeps one per agent [28], and IFTTT makes the item key part of its service contract [31]. The engine may accept `dedupe: <expression>` on a trigger over a bounded window for adapters that cannot guarantee single emission, but a flow should never need a provider's identity rules.

4. **Emit runs as events.** Six schemas are enough: `flow.run.started@1`, `flow.run.paused@1` (waiting or held, with reason), `flow.run.resumed@1`, `flow.step.ended@1`, `flow.run.ended@1` (succeeded, failed or cancelled) and `flow.run.suppressed@1` when the concurrency policy refused a start. Home Assistant records refused starts as traces, worth keeping [35]; Zapier does not record them at all [4].

5. **Use this run record.**

| Field | Type | Note |
| --- | --- | --- |
| `run_id` | ULID | sortable; the id every step event carries |
| `flow` | `{id, version}` | version pinned at start, as in Zapier and n8n [4][15] |
| `kind` | `live, test, replay` | Zapier separates live and test [4]; n8n separates manual and production [8] |
| `status` | enum | see item 7 |
| `trigger` | `{event_id, trigger_id, path, schema}` | Home Assistant's trigger id, generalised [39] |
| `dedupe_key` | optional string | only when the trigger declares one |
| `cause` | `{correlation_id, caused_by, parent_run_id}` | sub-flows set `parent_run_id` |
| `principal` | path | the flow's own path; grants are checked against it |
| `provenance` | `human, adapter, external_untrusted, llm_derived` | inherited along `caused_by` |
| `started_at`, `deadline`, `ended_at` | timestamps | deadlines cover waits and the whole run |
| `error` | `{code, message, step_id, retryable}` | mirrors n8n's error payload [12] |
| `steps` | array | one entry per step attempt |

6. **Give each step the same envelope.** `step_id` (stable within a definition version), `kind` (`condition, request, wait, branch, parallel, emit, call_flow`), `attempt`, `status`, `started_at`, `ended_at`, `request_event_id`, `output_event_ids[]`, `waiting_for {pattern, deadline}`, and `error {code, message, retryable}`. This is n8n's per-node data with events instead of items.

7. **Adopt one status vocabulary and map it to the engines.** Run (in the engine): `initialized, running, waiting, held, succeeded, failed, cancelled, suppressed`. Step: `pending, running, waiting, succeeded, failed, skipped, exhausted, expired`. `held` (blocked on something the run cannot fix itself) and `exhausted`/`expired` (retries used up, callback missing) come from Zapier [4]; `suppressed` is Home Assistant's refused start [35]; `skipped` is IFTTT's per-action skip [32].

8. **Take Home Assistant's concurrency modes verbatim.** `single`, `restart`, `queued` and `parallel`, plus `max` and `max_exceeded` [34]. The names are the clearest in the field, and Zapier's inability to serialise runs is documented as a limitation with duplicate actions as the consequence [5]. Default to `single` and record a `suppressed` run rather than only logging a warning.

9. **Steps act only through request events, under the flow's grants.** A step never writes another adapter's state. This is rule 3, and it is what makes replay and test runs honest: the same request is checked against the same grant. Conditions read the trigger payload or retained schemas, not a hidden cache.

10. **Waits are subscriptions with a deadline.** A `wait` step records the pattern and a deadline, sets the run to `waiting`, and is resumed by a matching event, as n8n's Wait node resumes with the same data [11]. Never hold a thread. With no storage adapter, waiting runs live only in engine memory and a restart loses them; that must be a documented property of the deployment.

11. **Retry at the step, with idempotency.** Each step carries an attempt number, a retry policy and a stable idempotency key derived from run and step ids. Exhausted retries produce `exhausted` and a failed run. Never retry a request whose adapter has not declared the operation idempotent; the bus delivery class already separates `latest` from `reliable`.

12. **Route errors to a flow, not a setting.** `on_error` names another flow, and the failing run ends with `failed` on `flow.run.ended@1`, carrying the fields n8n hands an Error Trigger: run id, failed step, error message, retry lineage and mode [12]. One error flow can serve many flows, as n8n allows [12].

13. **Treat tests as runs with a sink.** A `flow.test` request starts a run with `kind: test` and redirects outputs to a recorder adapter instead of the real ones. Huginn's dry run collects events and logs without saving them [27]; Zapier marks test runs and does not charge tasks for them [4]. Route redirection achieves both without a `dry_run` flag in every adapter.

14. **Make templates explicit, and keep retention out of the core.** A template is a definition with typed inputs and selector hints, instantiated by value, as Home Assistant's blueprint inputs work [37][38]; upgrading an instance is a new action, not an inheritance reload. Retention belongs to the storage adapter: n8n's age-and-count pruning and Home Assistant's trace cap are policies, not engine behaviour [14][35].

## Open questions

**Where does run state live when no storage adapter is installed?** Options: keep live runs in engine memory and accept losing waits on restart; refuse to start flows with waits without a storage adapter; or make the engine write a journal, which breaks principle 8. Recommendation: the second. A flow with a wait declares `durable: true` and will not start until a storage adapter is present.

**Should the first enable backfill history?** Zapier caches existing items and does not fire on them [2]; IFTTT returns the last 50 and relies on item ids [31]. Options: `now` (safe default), `backfill` with an explicit cursor, or a prompt at install. Recommendation: `now`, with an explicit backfill request. A flow that turns on a light should not replay a week of history.

**Does a flow run with its own grants or the trigger's?** Home Assistant deliberately separates the automation's context from the triggering user's permissions [40]. Reusing the trigger's grants would let a door sensor unlock a door because the person who last armed it could. Recommendation: the flow is a principal with grants fixed at install; `caused_by` is for explanation, not authority.

**How do conditions read current state?** Options: subscribe to retained schemas and keep a snapshot in the engine; emit a `state.get` request per condition; or restrict conditions to the trigger payload. Recommendation: retained schemas plus a snapshot at run start, with an explicit query step when a flow needs fresher data. How large a snapshot a flow may hold is still open.

**Is `held` a core status or an engine detail?** Zapier holds runs on expired connections and task limits [4]. In Totem a missing credential is an adapter problem, and the bus already answers requests with `denied`, `no_route` or `timeout`. Recommendation: keep `held` in the flow engine with a small reason enum (`credential`, `approval`, `rate_limit`, `other`), not in the core request envelope.

**Do templates inherit or copy?** Home Assistant inherits, so a template update changes every automation on reload [37]. Recommendation: copy on instantiate, record `template_id` and `template_version` on the instance, and make upgrade an explicit request that shows a diff.

**One run per event, or n8n-style batches?** n8n's array of items lets one step fan out over many records [9], but it makes every step a batch operator and every payload an array. Recommendation: one run per event, with a `batch` step kind that groups events by key and window and emits one event per group. Batching then has a name and a place in the run record.

**How much audit ships by default?** Principle 8 allows a default storage adapter with rolling retention, and principle 10 asks for an audit trail. Recommendation: the default adapter keeps run summaries (ids, statuses, timings, errors, step names) but not payloads, and never receives ephemeral schemas. What counts as a summary belongs to the default install, not the core.

## Sources

1. https://docs.zapier.com/integrations/build/trigger.md
2. https://docs.zapier.com/integrations/build/deduplication.md
3. https://docs.zapier.com/integrations/build/action.md
4. https://docs.zapier.com/zaps/review-the-run-history-of-a-zap.md
5. https://docs.zapier.com/zaps/zap-limitations.md
6. https://docs.n8n.io/build/understand-workflows.md
7. https://docs.n8n.io/build/understand-workflows/understand-executions.md
8. https://docs.n8n.io/build/understand-workflows/understand-executions/types-of-executions.md
9. https://docs.n8n.io/build/work-with-data/understand-n8ns-data-structure.md
10. https://docs.n8n.io/build/flow-logic.md
11. https://docs.n8n.io/build/flow-logic/wait.md
12. https://docs.n8n.io/build/flow-logic/handle-errors-gracefully.md
13. https://docs.n8n.io/build/understand-workflows/create-and-edit-credentials.md
14. https://docs.n8n.io/deploy/host-n8n/configure-n8n/scaling/manage-execution-data.md
15. https://docs.n8n.io/build/understand-workflows/save-and-publish-workflows.md
16. https://docs.n8n.io/deploy/host-n8n/configure-n8n/scaling/enable-queue-mode.md
17. https://raw.githubusercontent.com/n8n-io/n8n/master/LICENSE.md
18. https://nodered.org/docs/user-guide/concepts
19. https://nodered.org/docs/user-guide/messages
20. https://nodered.org/docs/user-guide/context
21. https://nodered.org/docs/user-guide/editor/workspace/subflows
22. https://nodered.org/docs/user-guide/handling-errors
23. https://nodered.org/docs/user-guide/editor/sidebar/debug
24. https://nodered.org/docs/user-guide/runtime/configuration
25. https://raw.githubusercontent.com/node-red/node-red/master/LICENSE
26. https://raw.githubusercontent.com/huginn/huginn/master/README.md
27. https://raw.githubusercontent.com/wiki/huginn/huginn/Creating-a-new-agent.md
28. https://raw.githubusercontent.com/huginn/huginn/master/app/models/agent.rb
29. https://raw.githubusercontent.com/huginn/huginn/master/LICENSE
30. https://ifttt.com/docs
31. https://ifttt.com/docs/api_reference
32. https://help.ifttt.com/hc/en-us/articles/360052451954-What-is-a-Filter
33. https://www.home-assistant.io/docs/automation/basics/
34. https://www.home-assistant.io/docs/automation/modes/
35. https://www.home-assistant.io/docs/automation/testing/
36. https://www.home-assistant.io/integrations/script/
37. https://www.home-assistant.io/docs/blueprint/
38. https://www.home-assistant.io/docs/blueprint/schema/
39. https://www.home-assistant.io/docs/automation/trigger/
40. https://data.home-assistant.io/docs/context/
41. https://raw.githubusercontent.com/home-assistant/core/dev/LICENSE.md
