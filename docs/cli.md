# The command line

`totem` controls your home from a terminal. It uses the same API as the app, with the same
access rules. It is installed with the hub; see [Install from source](install.md).

## Signing in

On the hub's own computer, you need no flags. `totem` finds the hub's address and access token
the same way `totemd` finds its configuration, and talks to `http://127.0.0.1:8787` when there
is no configuration to read.

```sh
totem status
```

```text
Hub           Totem 0.1.0 at http://127.0.0.1:8787
Status        Running
Integrations  3 integrations, all running
Devices       2 devices in 2 rooms
Approvals     Nothing waiting
```

From another computer, pass the hub's address and an access token with `--url` and `--token`,
or set them once in your shell. Replace the address and token with your own:

```sh
export TOTEM_URL="http://192.168.1.10:8787"
export TOTEM_TOKEN="your-access-token"
totem status
```

The hub's own token is only ever sent to the hub on this computer or to the address in its
configuration, never to another `--url`. Give other computers their own token with
`totemd access mint` (see [Security in plain words](security.md#access-for-other-people-and-apps)).

## Everyday commands

| Command | What it does |
| --- | --- |
| `totem status` | The hub, its version, its integrations and anything that needs attention. |
| `totem devices [--room <room>]` | Every device and its state. |
| `totem rooms` | Rooms and how many devices each has. |
| `totem on <device>`, `totem off <device>`, `totem toggle <device>` | Turn a device on or off. |
| `totem set <device> <setting> <value>` | Change brightness, temperature, position, volume, speed or color-temp. |
| `totem lock <device>`, `totem unlock <device>` | Lock or unlock. |
| `totem open <device>`, `totem close <device>` | A garage door, shade, blind or valve. |
| `totem arm home\|away\|night`, `totem disarm` | The alarm. Name the alarm when you have more than one. |
| `totem routines`, `totem routines run <routine>` | List routines, or run one now. |
| `totem scenes`, `totem scenes activate <scene>`, `totem scenes rename <scene> --to <name>` | List, activate or rename scenes. |
| `totem approvals`, `totem approvals allow <id>`, `totem approvals deny <id>` | Changes waiting for your approval. |
| `totem integrations` | Each integration and whether it is working. |
| `totem watch [--room <room>]` | What happens in your home, as it happens. Ctrl-C stops it. |
| `totem completions <shell>` | Tab completion for bash, zsh, fish, elvish or PowerShell. |

`totem --help` lists them all, and `totem <command> --help` explains one.

### Devices

```sh
totem devices
```

```text
Room       Device      State
Astronomy  Sun         No data
Helpers    Guest Mode  Off
```

Name a device the way the app does: by its name, or as `Room/Name`, in any case. A shorter name
works when only one device matches it.

```sh
totem on guest mode
```

```text
Guest Mode is on
```

```sh
totem set "ceiling lamp" brightness 40
```

```text
Ceiling Lamp brightness is 40%
```

When a name fits more than one device, `totem` lists them and changes nothing:

```text
"light" could be Kitchen/Counter Light, Patio/Patio Light. Say which one, for example: totem on "Kitchen/Counter Light"
```

### Approvals

Unlocking a door, moving a garage door or changing the alarm may need your approval, depending
on the access token in use. `totem` then says so and waits, 60 seconds by default
(`--wait <seconds>` changes it):

```text
Unlocking Front Door needs your approval. Waiting while someone allows it in the Totem app, or runs: totem approvals allow 3f9c2a1b
```

Allow or deny it from the app, or from another terminal:

```sh
totem approvals
totem approvals allow 3f9c2a1b
```

### Routines and scenes

```sh
totem routines run "porch light for guests"
totem routines run "porch light for guests" --check-conditions
totem scenes activate "movie night"
totem scenes rename "movie night" --to "Film night"
```

`--check-conditions` runs the routine only if its conditions are met, and says which one was
not. See [Routines and scenes](routines-and-scenes.md#run-a-routine-now).

### Integrations

```sh
totem integrations
```

```text
Integration         State    Detail
Device discovery    Running
Helpers             Running
Sunrise and sunset  Running
```

The states are explained in
[Troubleshooting](troubleshooting.md#what-the-integration-states-mean). You add, change and
remove integrations in the app, or in the configuration file; see
[Add your first devices](adding-devices.md).

## For scripts

Add `--json` to any command for JSON on standard output, errors included:

```sh
totem --json status
```

```text
{
  "approvals": 0,
  "devices": 2,
  "hub": {
    "address": "http://127.0.0.1:8787",
    "hub_id": "home",
    "name": "Totem",
    "version": "0.1.0"
  },
  "integrations": {
    "failed": 0,
    "running": 3,
    "total": 3
  },
  "problems": [],
  "rooms": 2,
  "status": "ok"
}
```

```text
{"error":{"code":"unknown_device","message":"No device is called \"sofa\". Run `totem devices` to see them all."}}
```

`totem --json watch` prints one JSON object per line.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Done. |
| 1 | Failed. |
| 2 | Usage: a mistyped command, or a name that fits more than one device. |
| 3 | Can't reach the hub. |
| 4 | Not signed in, or not allowed. |
| 5 | Not found: no such device, routine, scene or approval. |

## When something is wrong

```text
Can't reach the hub at http://127.0.0.1:8787. Is totemd running? Start it with `totemd`, or pass --url if it runs somewhere else.
```

Start the hub, or pass the right `--url`.

```text
The hub at http://127.0.0.1:8787 did not accept this access token. On the hub's machine, run `totemd token` to see the access token, then pass it with --token or set TOTEM_TOKEN.
```

The token is wrong or was revoked.

## Developer tools

`totem dev` reaches the raw API: technical device paths, message types, events, access rules and
integration packages. `totem dev --help` lists them. The everyday commands above are all most
people need.
