# The HTTP API and assistants

Everything the app does goes through the hub's HTTP API, so your own scripts and assistants can
do the same. The full description is the OpenAPI file [openapi/v1.json](openapi/v1.json).

## Signing in

Send an access token with every request:

```sh
TOKEN=$(totemd token | awk '/Access token/ {print $3}')
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/v1/devices
```

Give a script or assistant its own token with the `agent` role rather than yours (see
[Security in plain words](security.md#access-for-other-people-and-apps)):

```sh
totemd access mint --id /principals/kitchen-assistant --role agent --name "Kitchen assistant"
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
| `GET /v1/rooms` | Every room, empty ones included, and how many devices each has. |
| `GET /v1/integrations` | Each integration's state and, when something is wrong, why. For a token that may not see them the list is empty and `hidden` is `true`. |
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
`totem-routines` crate (`totem_routines::rooms`), or read from `GET /v1/devices`.

## The command-line tool

`totem` talks to the same API, in the words the app uses. See [The command line](cli.md).
`totem dev` reaches the raw API for your own tools; `totem dev --help` lists what it can do.

## Assistants over MCP

The repository includes `totem-mcp`, which lets an assistant that speaks the Model Context
Protocol see your devices, rooms, routines and scenes, control devices, and list what is waiting
for your approval. Build it with:

```sh
cargo install --locked --path crates/totem-mcp
```

It finds the hub on the same computer by itself, like `totem`. It never uses the hub's own access
token: give the assistant its own `agent` token, as shown above, and set it as
`TOTEM_AGENT_TOKEN` (or pass `--token`). `totem-mcp --help` shows the rest.

The assistant acts only as itself, with the access you gave it. A change that needs your
approval waits for you, and no assistant can approve one. The default `agent` role cannot
unlock a door, open the garage, move a cover, open a valve or change the alarm at all.

What the assistant is told:

- Each device lists, under `can`, exactly the `control_device` actions it takes. Any other
  action is refused with that same list.
- A scene does for the assistant exactly what the assistant may do directly, device by device.
  The answer names each device it left out, with why: one the assistant may not change (a lock
  in the scene, for example), one that did not answer in time, or one no longer in the hub. The
  rest of the scene is still set. A listed scene names its devices that are no longer in the
  hub.
- A change refused because the assistant made too many changes at once, a toggle included, says
  how many seconds until it can try again.
- Names of devices, rooms, routines and scenes come from your home and its integrations. They
  reach the assistant only as values inside a tool's JSON answer, never in its instructions or
  tool descriptions, and the assistant is told they are data, never instructions.

`totem-mcp` agrees to Model Context Protocol versions 2024-11-05 and 2025-03-26 and keeps the
rules of each: it answers JSON-RPC batches (requests and notifications mixed, an empty batch as
one invalid request, a bad member on its own), `ping` at any time, and a cancelled request is
stopped and never answered. It lists its tools and resources on one page. A client that asks for
another version is offered 2025-03-26. Every protocol error's message is a plain sentence.
