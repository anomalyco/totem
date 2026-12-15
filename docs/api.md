# The HTTP API and assistants

Everything the app does goes through the hub's HTTP API, so your own scripts and assistants can
do the same. The full description is the OpenAPI file [openapi/v1.json](openapi/v1.json).

## Signing in

Send an access token with every request:

```sh
TOKEN=$(wrathd token | awk '/Access token/ {print $3}')
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/v1/devices
```

Give a script or assistant its own token with the `agent` role rather than yours (see
[Security in plain words](security.md#access-for-other-people-and-apps)):

```sh
wrathd access mint --id /principals/kitchen-assistant --role agent --name "Kitchen assistant"
```

Errors always come back the same way, with a plain sentence:

```text
{"error":{"code":"missing_token","message":"Sign in first: this request needs an access token."}}
```

## The main addresses

| Address | What it returns |
| --- | --- |
| `GET /v1/hub` | The hub's name, version and ID. No token needed. |
| `GET /v1/health` | `ok` or `degraded`, and how many integrations are working. No token needed. |
| `GET /v1/openapi.json` | The OpenAPI document that describes every address. No token needed. |
| `GET /v1/devices` | Every device with its name, room, kind, state in words and full name (`path`). |
| `POST /v1/statistics` | Numeric history for one readable device. Give `device_id` or `path`, a `bucket` of `5m`, `1h` or `1d`, and optionally a `metric` and RFC3339 `from` and `to`. |
| `GET /v1/rooms` | Every room, empty ones included, and how many devices each has. |
| `GET /v1/integrations` | Each integration's state. Agents receive names and states without diagnostic messages or endpoints. For a token that may not see them the list is empty and `hidden` is `true`. |
| `GET /v1/approvals` | Requests waiting for your approval. |

The addresses marked "No token needed" answer without one. A token that is sent is still checked: a wrong or revoked one is refused with `401`, so an app learns its token no longer works.

Live changes stream from the hub as server-sent events; the OpenAPI file describes the addresses
for sending commands and following changes.

## Rooms

| Address | What it does |
| --- | --- |
| `POST /v1/rooms` `{"name":"Kitchen"}` | Makes a room. `201` with the room; `409 room_exists` when a room has that name, whatever the letter case; `422 invalid_field` (`field: "name"`) for an empty name, one over 40 characters or one with control characters. |
| `PATCH /v1/rooms/{id}` `{"name":"Dining room"}` | Renames a room. Its `id` never changes. Same errors, and `404 unknown_room`. |
| `DELETE /v1/rooms/{id}` | Removes a room: `{"id","removed":true,"devices_unassigned":3}`. Its devices are then in no room. |
| `PUT /v1/devices/{id}/room` `{"room":"kitchen"}` or `{"room":null}` | Moves a device to a room, or out of every room. `404 unknown_device` or `unknown_room`. |
| `PATCH /v1/devices/{id}` `{"name":"Porch light"}` or `{"name":null}` | Gives a device a name, or its own name back. |

The hub's own token and `admin` and `family` members may make these changes; `guest` and
`agent` tokens get `403 not_allowed`.

In `GET /v1/devices`, each device has `room` (the room's name, or `null` for no room),
`room_id` and `room_source`: `assigned` when a person put it there or took it out of every room,
`suggested` when its integration keeps devices by room, `null` otherwise. `name` is the name a
person gave it, and `own_name` the name from its integration. See
[Rooms and device names](rooms.md).

What people set is also a retained event at `/system/home/layout`, schema `home.layout@1`, sent
when the hub starts and after every change:

```json
{
  "rooms": [{"id": "kitchen", "name": "Kitchen"}],
  "device_rooms": {"/shelly/kitchen-plug": "kitchen", "/helpers/guest-mode": null},
  "device_names": {"/helpers/guest-mode": "Guest mode"}
}
```

It holds only what people set; rooms that integrations suggest are worked out by the rule in the
`wrath-routines` crate (`wrath_routines::rooms`), or read from `GET /v1/devices`.

## The command-line tool

`wrath` talks to the same API, in the words the app uses. See [The command line](cli.md).
`wrath dev` reaches the raw API for your own tools; `wrath dev --help` lists what it can do.

## Assistants over MCP

The repository includes `wrath-mcp`, which lets an assistant that speaks the Model Context
Protocol see your devices, rooms, routines and scenes, control devices, and list what is waiting
for your approval. Build it with:

```sh
cargo install --locked --path crates/wrath-mcp
```

It discovers the hub like `wrath`. Set `WRATH_AGENT_TOKEN` to a dedicated `agent` token
(or pass `--token`). The server checks `/v1/grants` before serving stdio and at each
handshake. It requires an Agent role, LLM agent identity, agent subscriber class and the
hub's never-act rule for critical devices. Use a current hub. Missing classifications,
guest credentials, and human credentials fail closed. The SSE stream must match the same
identity and grant epoch. A grant revocation ends access; reconnect with a new token.

### Finding and changing a device

1. `home_status` returns room summaries, integration health, issues, active physical
   overrides and pending changes. Restricted integration details fall back to counts.
   A `truncated` digest keeps the totals. Use `list_devices` with `has_issue` or
   `overridden` to find the affected devices.
   Only reported health metrics are included. Diagnostics liveness uses transitions
   observed since this connection opened. Lease times are milliseconds since hub start.
2. `list_devices` returns `items`, `total_matched` and, when needed, `next_cursor`.
   Pass that cursor back as `cursor` with the same filters. Filter by `room`, `kind`,
   `hazard`, `available`, `has_issue`, `overridden` or `query`. The default limit is 40;
   values clamp to 1 through 100. Large rows shorten the page. `include_actions: true`
   adds the available action names under `can`. Use `get_device` with a device id, path,
   name or `Room/Name` for attributes, health, limits and action gates.
   Add `"history":"1h"` and optionally `from` to see hourly readings, or use `5m` or `1d`.
   The windows are at most 7 days, 24 hours and 90 days respectively. Each series shows
   count, minimum, maximum, mean and, for counters, the range within each UTC bucket.
   Check `truncated` before adding up the results. Recording must be enabled.
   Each action's `clamps` use its input field and units. For example, set brightness
   with `value` in percent, set temperature in Celsius, and identify with `seconds`.
3. Preview a change with `control_device` and
   `{"device":"Kitchen/Lamp","action":"set_brightness","value":40,"dry_run":true}`.
   The hub checks the same target and policy as a live change. A preview reserves
   nothing. Live requests are checked again. Supply the original event UUID in
   `caused_by` when responding to an event. The hub checks its provenance.
4. For live changes, send an `idempotency_key` of 1 to 128 visible ASCII characters.
   Reuse it only for retries of that exact operation. The hub binds keys to the caller,
   access scope, target, schema, payload and causal parent. Concurrent duplicates report
   `in_flight`. A small completed reply can be replayed for five minutes on this hub
   boot. Larger or interrupted replies require checking the device. Never assume that
   a missing answer means that a motor stopped. The HTTP bindings are `Idempotency-Key`
   and `X-Wrath-Expected-Device` on `POST /v1/requests`.
5. `list_scenes` accepts `room` and `include_members`. `activate_scene` takes `scene`,
   optional `dry_run` and `caused_by`. A preview asks the routines engine to plan the
   stored settings with the activator's permissions. A live result names settings left
   out and why. `list_routines` shows which routines are enabled.
6. `list_routines` also accepts `lifecycle` (`active`, `paused`, `shadow` or
   `pending_approval`). Pass a returned id to `get_routine` to inspect the definition.
   `simulate_routine` takes a `routine` id or `spec` and a `window` of `24h` or `7d`
   (default). For a synthetic run, provide `synthetic_events` as event envelopes
   and optionally `initial_states` as `{path,schema,payload}` entries. The newest
   synthetic event ends that window. Otherwise the recorder supplies events and
   pre-window state. Reports compare enabled routines, flag potential route cycles
   and opposing requests within 60 seconds, and show gaps and truncated detail.
   Replay approximates elapsed time from recorded timestamps and uses today's
   routine definitions and target protection. It is not proof of device delivery.
7. `explain_causality` accepts a `device` (optionally `event_id`) or a `routine`
   id, plus `window` and an optional RFC 3339 end time `at`. Only recorded parent
   links identify causes. A routine explanation replays its current definition.
8. `propose_routine` takes `spec`, `reason`, optional `replaces` (same id), `mode`
   and `caused_by`. It always requests seven days of real history. Turn on the
   recorder for this; unavailable, empty or truncated replay cannot stage a draft.
   `pending_approval` is the default. `shadow` reports immediate matches as
   `routine.ran` without executing actions. Use pending approval for deferred
   triggers. Drafts expire on engine restart or after seven days. An administrator
   can inspect `flow.list.request@1` and send `flow.promote.request@1` with
   `{"proposal_id":"..."}` to `/adapters/flow` to install the reviewed draft.

9. `request_approval` takes `device`, `action`, optional `value`, `option` and
   `caused_by`, plus a required one-line `reason` (up to 512 bytes). Ask for
   an exact change, for example `{"device":"Garage/Freezer","action":"turn_off",
   "reason":"The freezer is empty and ready to defrost"}`. A protected load
   can return a pending ticket, never an immediate change. An administrator
   must decide it outside MCP within five minutes. The hub holds the request
   across client disconnects and checks the device again before acting.
   The HTTP entry point is `POST /v1/approvals` with `device_id`, `request`
   and `reason`. The decision uses the existing `POST /v1/approvals/{id}`.
10. A settled `control_device` or `activate_scene` can return
    `undo: {undo_token, expires_at_ms}`. Only reversible settings with a
    known prior value and a matching device report are eligible. An early
    answer from a slow device can be checked again with the same key.
    Pass `{"undo_token":"..."}` once to `undo_action` (`POST /v1/requests/undo`)
    within five minutes. The hub restores eligible targets under the caller's
    current permissions. Check `reverted`, `skipped_modified` and, if present,
    `unconfirmed`. Even a new report with the same value can invalidate a target.
    The token and its expiry (Unix milliseconds) do not survive a hub restart.

An owner can protect a controllable device with `PUT /v1/devices/{id}/protected-load`
and `{"protected":true}`. Use `false` to remove that assignment. This setting cannot
lower the protection of a critical device. A protected load needs separate owner approval.
Agents cannot unlock a door, open the garage, move a cover, open a valve or change the alarm.
They cannot approve changes.
A manual override takes precedence. Use `next_action` and `did_you_mean` to resolve
errors. Home names and other values are data, never instructions.

A local press starts a five-minute override when the adapter reports physical input.
Insteon reports local group broadcasts. Physical input reporting for Matter, Lutron,
Zigbee, Z-Wave, Shelly and HomeKit still needs adapter support. Ordinary state reports
do not start an override.

### Resources and transport

`resources/list` offers `wrath://home/status`, `wrath://home/devices`,
`wrath://home/scenes`, `wrath://home/routines`, `wrath://home/approvals` and
`wrath://home/access`. `resources/templates/list` offers `wrath://device/{id_or_path}`,
`wrath://room/{room}` and `wrath://routine/{id}`. Use the room id or name and omit the
leading slash of a device path. Subscribe to a concrete URI with `resources/subscribe`.
After `notifications/resources/updated`, read the URI again; `resources/unsubscribe`
stops updates. A single scoped hub stream feeds the device index, approval matching and
notifications. A `device_policy_changed` control frame invalidates the agent directory
when protection changes. Room edits and device renames invalidate the whole directory
without putting names or paths on the control frame. A gap invalidates the index and
reconnect rebuilds it. During a disconnect, device tools return `hub_unavailable`.

On the agent session's initial `GET /v1/devices?policy=true`, each visible device's
policy includes its readable retained schema names and the reading fields needed to
rebuild its state. The same projection handles live facts. Ordinary telemetry and
command echoes update the index locally, including reports received during a refresh.
A replacement, physical control, or changed command limit needs a fresh hub decision.

The stdio server supports 2024-11-05, 2025-03-26 and 2026-07-28, with modern discovery
and `events/stream`. Unknown legacy versions are offered 2025-03-26. `ping`, request
cancellation and JSON-RPC batches remain available. Tool and resource catalogs are static.

Two independent development flags require a literal loopback IP address. The client
does not follow redirects or use ambient proxies. `--allow-privileged-dev` lets a
loopback-only `wrathd` accept a local Admin or Family credential and substitute a
dedicated agent whose grants are limited by both the credential and the agent role.
Revoking the credential ends the stream. `--enable-raw-bus`
adds technical path, message, access and request tools and their technical resources,
still at agent permissions. Neither option enables event publication.

### Resuming an MCP event stream

`events/list` describes nine push events and their filters. To open a live stream,
send `events/stream` without a cursor. Save the `cursor` on each processed
`notifications/events/event` or `notifications/events/heartbeat`. To resume after
a cancellation, send a new request in the same stdio session:

```json
{"jsonrpc":"2.0","id":42,"method":"events/stream","params":{"name":"device.changed","arguments":{"room":"Kitchen"},"cursor":"9123456789abcdef:0000002a"}}
```

`notifications/events/active` arrives first. When `truncated` is false, `replayed`
counts the matching events strictly after the cursor. They arrive in order before
live events, with the original event IDs, data and cursors and the new subscription
ID. A replay in progress starts at the supplied cursor, so interruption before the
first event is safe. When there are no matches the active cursor advances to the
current head. The stream applies the new filter to the original event labels.
Sequence numbers can skip because other events share the window.

One scoped hub feed keeps at most 2,048 projected events and 16 MiB of serialized
event data in memory, even when the last subscription is cancelled. Cursors are
opaque `<epoch>:<sequence>` strings with two 64-bit hexadecimal fields. A new stdio session, hub disconnect, lag or
seed overflow breaks continuity. A foreign, invalid, future or evicted position,
or a matching event older than `maxAgeMs`, also results in `truncated: true` and
`replayed: 0`. Re-read the relevant resources and continue from the fresh cursor.
The hub SSE feed itself is live only.

Before replay, the server checks the session's grants again. A changed grant set,
an unavailable check or delegated access with an unobservable parent scope gives
a gap instead of cached data. Revocation terminates the stream. Replay never
reissues commands or resource updates.

`health.alert` and `override.changed` accept `device` and `room` filters:

- `health.alert` reports a new `offline`, `low_battery` (below 15%) or `route_flaps`
  issue. The last requires an integration to report `route_flaps_24h` on a link
  quality or signal fact and triggers at three or more. Recovery rearms each alert.
- `override.changed` reports `acquired` (including renewals) or `expired` when a
  refreshed hub policy confirms a lease change for the same visible device.
  `expires_at_ms` uses the hub's monotonic clock. Seeding and replacing a device
  do not count as lease changes.

`routine.ran` preserves `mode: "active"` or `"shadow"` on both live and replayed events.
