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
| `GET /v1/devices` | Every device with its name, room, kind, state in words and full name (`path`). |
| `GET /v1/rooms` | Rooms and how many devices each has. |
| `GET /v1/integrations` | Each integration's state and, when something is wrong, why. |
| `GET /v1/approvals` | Requests waiting for your approval. |

Live changes stream from the hub as server-sent events; the OpenAPI file describes the addresses
for sending commands and following changes.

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
unlock a door, open the garage, move a cover or change the alarm at all.
