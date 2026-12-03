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

`totem` talks to the same API:

```sh
totem --url http://127.0.0.1:8787 --token "$TOKEN" health
```

Its commands are being made friendlier. In this version it defaults to port 8080, so always pass
`--url http://127.0.0.1:8787`, and its help uses technical terms. `totem --help` lists what it
can do.

## Assistants over MCP

The repository includes `totem-mcp`, which lets an assistant that speaks the Model Context
Protocol use the hub with an `agent` token. Build it with
`cargo install --locked --path crates/totem-mcp`; `totem-mcp --help` shows how to connect it. Like
`totem`, it defaults to port 8080 in this version: pass `--url http://127.0.0.1:8787`.
An `agent` token can never unlock a door, open the garage, move a cover or change the alarm.
