# The command line

`wrath` controls your home from a terminal. It uses the same API as the app, with the same
access rules. It is installed with the hub; see [Install](install.md).

## Signing in

On the hub's own computer, you need no flags. `wrath` finds the hub's address and access token
the same way `wrathd` finds its configuration, and talks to `http://127.0.0.1:8787` when there
is no configuration to read.

```sh
wrath status
```

```text
Hub           Wrath 0.1.0 at http://127.0.0.1:8787
Status        Running
Integrations  3 integrations, all running
Devices       2 devices in 2 rooms
Approvals     Nothing waiting
```

From another computer, pass the hub's address and an access token with `--url` and `--token`,
or set them once in your shell. Replace the address and token with your own:

```sh
export WRATH_URL="http://192.168.1.10:8787"
export WRATH_TOKEN="your-access-token"
wrath status
```

The hub's own token is only ever sent to the hub on this computer or to the address in its
configuration, never to another `--url`. Give other computers their own token with
`wrathd access mint` (see [Security in plain words](security.md#access-for-other-people-and-apps)).

## Everyday commands

| Command | What it does |
| --- | --- |
| `wrath status` | Hub health, integrations, up to five devices not answering and today's Energy summary when present. |
| `wrath devices [--room <room>]` | Every device and its state. `--room "No room"` lists the devices in no room. |
| `wrath devices show <device>` | Inspect a device's reading, availability, capabilities, path and integration. |
| `wrath history <device>` | Recorded numeric readings, grouped by metric and UTC time bucket. |
| `wrath logs` | Read recent local warnings and errors, or save a redacted text file with `--export <path>`. |
| `wrath devices move <device> --to <room>`, `wrath devices move <device> --no-room` | Move a device to a room, or out of every room. |
| `wrath devices rename <device> --to <name>`, `wrath devices rename <device> --own-name` | Give a device a name, or its own name back. |
| `wrath devices identify <device> [--seconds <seconds>]` | Blink or flash a device so you can find it (1 to 60 seconds, default 10). |
| `wrath rooms` | Rooms and how many devices each has, and how many are in no room. |
| `wrath rooms add <name>`, `wrath rooms rename <room> --to <name>`, `wrath rooms remove <room> [--yes]` | Make, rename or remove a room. Removing a room with devices asks first. |
| `wrath on <device>`, `wrath off <device>`, `wrath toggle <device>` | Turn a device on or off. A toggle is decided by the hub, one at a time per device, so toggles sent together each flip it once; it needs routines turned on (`[flows]`). |
| `wrath set <device> <setting> <value>` | Change brightness, temperature, position, volume, speed or color-temp, or a thermostat's mode (`wrath set thermostat mode heat`: heat, cool, auto or off). |
| `wrath lock <device>`, `wrath unlock <device>` | Lock or unlock. |
| `wrath open <device>`, `wrath close <device>` | A garage door, shade, blind or valve. |
| `wrath arm home\|away\|night`, `wrath disarm` | The alarm. Name the alarm when you have more than one. |
| `wrath routines`, `wrath routines run <routine>` | List routines, or run one now. |
| `wrath routines show <routine>`, `wrath scenes show <scene>` | Inspect a routine's trigger, conditions, actions and last run, or a scene's settings or integration source. |
| `wrath routines add "<sentence>"`, `wrath routines on`, `off`, `remove <routine>` | Make a routine from a sentence; turn one on or off, or delete it. |
| `wrath scenes`, `wrath scenes save <name> [--room <room>] [--set <target>=<action>]`, `wrath scenes activate <scene>`, `wrath scenes rename <scene> --to <name>`, `wrath scenes remove <scene>` | List, save, activate, rename or remove scenes. |
| `wrath approvals`, `wrath approvals allow <id>`, `wrath approvals deny <id>` | Changes waiting for your approval. |
| `wrath integrations` | Each integration and whether it is working. |
| `wrath integrations available [<words>]`, `wrath integrations found` | What the hub can add, and supported devices it found on your network. |
| `wrath integrations add <integration> --set <key>=<value>` | Add an integration. See [Integrations](#integrations). |
| `wrath integrations settings`, `change`, `off`, `on`, `remove <integration>` | See, change, turn off, turn on or remove one. |
| `wrath integrations apple-home` | The code that adds the hub to the Apple Home app. |
| `wrath matter parse <code>` | Inspect a Matter QR code (`MT:...`) or 11/21-digit manual pairing code offline. |
| `wrath matter add <code> --host <ip> [--port <port>]`, `list`, `share <node>`, `remove <node> --yes` | Commission, list, share (multi-admin) and remove native Matter devices. Owner only. |
| `wrath sunrun login [--phone <number> \| --email <address>] [--code <code>] [--prospect-id <id>]` | Sign in to mySunrun with a one-time SMS or email code and seal tokens in the hub vault. |
| `wrath watch [--room <room>] [--limit <N>]` | What happens in your home, as it happens. Ctrl-C stops it, or `--limit` after that many lines. |
| `wrath completions <shell>` | Tab completion for bash, zsh, fish, elvish or PowerShell. |

`wrath --help` lists them all, and `wrath <command> --help` explains one.

### Devices

```sh
wrath devices
```

```text
Room     Device      State
Office   Lamp        On
Office   Desk strip  Not answering since 14:32
No room  Guest Mode  Off
No room  Sun         Not answering
```

Offline devices read "Not answering", with the time on the home's clock when known.
Combine filters to narrow the list. `--match` searches names, rooms and paths regardless of case.

```sh
wrath devices --unavailable
wrath devices --room Office --kind light --match desk
wrath devices show "Office/Desk strip"
```

Name a device the way the app does: by its name, or as `Room/Name`, in any case. A shorter name
works when only one device matches it. A device in no room is named by its name alone. When
two devices in the same place share a name, `wrath` lists them by their path (such as
`/helpers/hallway`), which works as a name too; renaming one, or moving it to another room,
tells them apart for good.

```sh
wrath on guest mode
```

```text
Guest Mode is on
```

```sh
wrath set "ceiling lamp" brightness 40
```

```text
Ceiling Lamp brightness is 40%
```

When a name fits more than one device, `wrath` lists them and changes nothing:

```text
"light" could be Kitchen/Counter Light, Patio/Patio Light. Say which one, for example: wrath on "Kitchen/Counter Light"
```

### Rooms

```sh
wrath rooms add Office
wrath devices move guest mode --to Office
wrath devices rename guest mode --to Visitors
wrath rooms rename office --to Study
wrath rooms remove study --yes
```

```text
Added the room Office.
Moved Guest Mode to Office.
Renamed Guest Mode to Visitors.
Renamed Office to Study.
Removed the room Study. 1 device is now in no room.
```

A device you renamed is found by the name you gave it. A name you gave it before is forgotten
as soon as you give it another. Its own name, the one its integration gives it (`own_name` in
`wrath --json devices`), still finds it, unless another device is shown with that name: the
name a device is shown with wins. A device can't be given the own name of another device in
its room; if two devices there still share a name that way, both are offered and neither is
guessed. In an integration's own settings, two devices of the
same list can't have one name; the message names the one that has it.

`wrath rooms remove` asks before it removes a room that has devices in it; `--yes` skips the
question, and without a terminal to ask in it stops with exit code 2 and says how to confirm.
See [Rooms and device names](rooms.md) for where rooms come from.

### Approvals

Unlocking a door, moving a garage door or changing the alarm may need your approval, depending
on the access token in use. `wrath` then says so and waits, 60 seconds by default
(`--wait <seconds>` changes it):

```text
Unlocking Front Door needs your approval. Waiting while someone allows it in the Wrath app, or runs: wrath approvals allow 3f9c2a1b
```

Allow or deny it from the app, or from another terminal:

```sh
wrath approvals
wrath approvals allow 3f9c2a1b
```

### History and logs

```sh
wrath history Energy --bucket 1d --metric grid_import_kwh
wrath history Bedroom --bucket 5m --from 2026-12-01T08:00:00Z --to 2026-12-01T10:00:00Z
wrath logs --level warn --grep bridge --since 30m
wrath logs --since 1d --level error --export errors.txt
```

History requires the recorder. Buckets of `5m`, `1h` (default) and `1d` cover up to 24 hours,
7 days and 90 days respectively. By default the window ends at the current time. Use RFC 3339 timestamps
for an inclusive `--from` and exclusive `--to`, or `--metric` for an exact property name.
Delta is the observed range of a cumulative counter in that bucket. `--json` returns the hub's
statistics response.

Log filters apply locally to the latest `--tail` entries (default 200, maximum 500), including
JSON and exports. `--level` matches an exact level. `--grep` searches targets, messages and
fields regardless of case. `--since` accepts a duration such as `2h` or an RFC 3339 timestamp.

### Routines and scenes

```sh
wrath routines add "At sunset, turn on the porch light"
wrath routines add "At 10 pm, turn off the porch light" --name "Porch off for the night"
wrath routines off "porch light at sunset"
wrath routines on "porch light at sunset"
wrath routines remove "porch light at sunset" --yes
wrath routines run "porch light for guests"
wrath routines run "porch light for guests" --check-conditions
wrath scenes save "Movie night"
wrath scenes save "Evening" --room Kitchen --room Bedroom
wrath scenes save "Good Night" --set "Living Room Lamp=off" --set "Bedroom=brightness:10"
wrath scenes activate "movie night"
wrath scenes rename "movie night" --to "Film night"
wrath scenes remove "film night"
```

`wrath scenes` lists saved scenes and scenes from integrations such as Hue. You can activate
either by name or ID. Rename or remove an integration scene in its own app.

`wrath scenes save` captures current device settings. Repeat `--room` to limit the capture to
the rooms you name. Alternatively, repeat `--set "target=action"` to save settings without
changing any devices. Name a device, use `Room/Device`, or name a room to set all its lights
and switches that support the action. Use `on`, `off`, `brightness:0` through `brightness:100`,
`color-temp:2700` (kelvin), `color:orange` or `color:#FF6A00`.

```text
Saved Porch on: 2 devices. Bring it back with: wrath scenes activate "Porch on"
```

`wrath scenes activate` says how many devices it set, or, when some of it did not go through,
how many settings were applied and how many were refused.

`wrath routines add` reads the sentence the way **Fill in** does in the app, against your own
devices, prints the steps it understood and asks before it saves. The routine is named from what
it does, like "Porch light at sunset"; `--name` gives it your own name. `--yes` saves without asking;
with `--json` it prints the steps as JSON. When it cannot place a word, or the hub cannot run
what the sentence asks, it says so in one sentence, saves nothing and exits with code 2:

```text
Wrath read this as:
  When     At sunset
  Then     Turn on Porch Light
Saved the routine Porch light at sunset. It is on. See it with: wrath routines
```

`--check-conditions` runs the routine only if its conditions are met, and says which one was
not. See [Routines and scenes](routines-and-scenes.md#run-a-routine-now).

### Integrations

```sh
wrath integrations
```

```text
Integration         State    Detail
Device discovery    Running
Sunrise and sunset  Running
Weather             Running
```

The states are explained in
[Troubleshooting](troubleshooting.md#what-the-integration-states-mean). Your own access token
and an `admin` token can add, change or remove integrations; other tokens cannot.

**What you can add.** `wrath integrations available` lists every integration the hub can add.
Add words to search, or name one to see the settings it takes:

```sh
wrath integrations available sunrise
```

```text
Integration         Id   Category  How it is added  State
Sunrise and sunset  sun  Other     Form             Not added

Sunrise and sunset: Sunrise and sunset times for your home, for routines.
Settings:
  latitude  Latitude (required, a number): Where your home is, for example 52.37. Your phone's map app shows it.
  longitude  Longitude (required, a number): Where your home is, for example 4.9.
Add it with: wrath integrations add sun --set latitude=... --set longitude=...
```

**What the hub found.** `wrath integrations found` lists supported devices that announced
themselves on your network. `--found <id>` adds one with its address filled in:

```text
Id          Name         Integration  Address     Model   State
f-3c1a9e20  Hall bridge  Philips Hue  192.0.2.10  BSB002  Not added

Add one with: wrath integrations add --found <id>
```

**Add one.** Name the integration by its id or its name, and give each setting as
`--set <key>=<value>`:

```sh
wrath integrations add sun --set latitude=52.37 --set longitude=4.90
```

```text
Added Sunrise and sunset. It is running.
```

A setting left out is named, with how to give it:

```text
Sunrise and sunset needs longitude (Longitude: Where your home is, for example 4.9). Give it with --set longitude=VALUE.
```

For several devices of one kind, number them from 1: `--set devices.1.name=Kitchen
--set devices.1.host=192.168.1.21 --set devices.2.name=Porch --set devices.2.host=192.168.1.22`.

**Passwords and keys** are never given with `--set`, where they would stay in your shell
history. Name an environment variable that holds one with `--secret-env <key>=<variable>`, pipe
it in with `--secret-stdin <key>`, or leave it out and `wrath` asks for it without showing what
you type. Passwords are kept in the hub's vault and never printed.

```text
password is a password or key, so wrath does not take it with --set, where it would stay in your shell history. Use --secret-env password=VARIABLE to read it from an environment variable, --secret-stdin password to read it from standard input, or leave it out to be asked.
```

A value the hub refuses is shown against its setting:

```text
host (Broker address): Enter an address on your home network, like 192.168.1.20.
```

**Bridges with a button.** Philips Hue and Lutron Caseta pair with a press of the button on the
bridge. In a terminal, `wrath` says what to press and waits for Enter. From a script, it prints
the step and the command that goes on, then exits:

```text
Press the link button: Press the round button on top of the bridge, then run the command below.
When that is done, run: wrath integrations continue p_0f1d9964aada
To stop, run: wrath integrations cancel p_0f1d9964aada
```

If the bridge did not see the press, `wrath integrations continue` says so and exits with code
1; press the button and run it again.

**See and change one.**

```sh
wrath integrations settings sun
wrath integrations change sun --set latitude=48.85
wrath integrations off sun
wrath integrations on sun
```

```text
Integration  Sunrise and sunset (sun)
Set up in    The app or wrath
Turned       On

Settings
  latitude = 52.37
  longitude = 4.9
Changed Sunrise and sunset. It is running.
Turned off Sunrise and sunset.
Its settings are kept. Run `wrath integrations on sun` to start it again.
Turned on Sunrise and sunset. It is running.
```

This works for an integration added with `wrath` or the app (`Set up in  The app or wrath`).
One set up in the hub's `wrath.toml` file is changed there, and the hub restarted:
`wrath integrations off`, `on` and `change` say so and change nothing.

A change keeps every setting it does not name, and saved passwords unless you give new ones.
A saved password or key belongs to the settings it was saved for: changing a device's type
drops one the new type does not use, and asks for the new type's own. To forget one, name it
with `--clear`, by device number or as `settings` lists it:

```sh
wrath integrations change frigate --clear devices.1.token
```

One device of a list is removed by its name or number, and one is added at the end, without
typing the rest of the list again. Every `--add` for one list makes one device; its password is
`devices.new.password`:

```sh
wrath integrations change helpers --remove switches.Kettle
wrath integrations change tplink --add devices.name="Office plug" --add devices.host=192.168.1.30
```

**Remove one.** `wrath` asks first. Without a person at the terminal, add `--yes`:

```sh
wrath integrations remove sun --yes
```

```text
Removed Sunrise and sunset. Its settings, saved passwords and devices are gone.
```

**Apple Home.** `wrath integrations add homekit` turns the Apple Home bridge on.
`wrath integrations apple-home` then prints the pairing code and a QR code to scan in the Home
app; see [Apple Home](apple-home.md).

Integrations that need rules, people or a cloud sign-in are set up in the configuration file;
`wrath integrations add` says so and names the guide. See
[Add your first devices](adding-devices.md#add-one-in-the-configuration-file).

### Matter

When the hub runs its native Matter controller, the hub's owner can commission, list, share
and remove Matter devices directly from the terminal. Family, guest and assistant tokens are
refused.

```sh
wrath matter parse 3497-011-2332
wrath matter add 3497-011-2332 --host 192.168.1.40 --port 5540
wrath matter list
wrath matter share 2 --timeout-secs 180
wrath matter remove 2 --yes
```

`wrath matter parse` works offline without a hub and checks the pairing code, printing its
discriminator, vendor and product ids (when carried) and discovery flags without printing the
setup passcode. `wrath matter share` opens a timed multi-admin commissioning window and prints
a pairing code and `MT:` QR payload to paste into Apple Home, Google Home or another Matter
controller. `wrath matter remove` asks first at a terminal, or requires `--yes` in scripts.

## Preview a move from Home Assistant

Set `WRATH_HA_TOKEN` to a Home Assistant long-lived access token, then use your server's
private IP address or `localhost`. You can also pass `--token <TOKEN>`. This command ignores
`WRATH_URL` and `WRATH_TOKEN` and needs no Wrath hub.

```sh
wrath import ha --url http://192.168.1.20:8123
wrath import ha --url http://192.168.1.20:8123 --json
wrath import ha --url http://192.168.1.20:8123 --write-rooms ./rooms.toml
```

The command reads the registries and current states once. It never calls a service or
changes Home Assistant. The report counts entities by room and suggests a built-in
integration, a plugin or the HA Bridge for each platform. Check support for your models
before pairing. Automations, scripts and scenes appear separately as a checklist to
recreate by hand. An idle script can still be enabled.

Review the starter `rooms.toml` in the preview. It lists rooms only; assign devices after
pairing. Skipped areas need a new name or space within the room limit. `--write-rooms`
saves the preview atomically (owner-only on Unix). Use `--force` to replace an existing file.

## For scripts

Add `--json` to any command for JSON on standard output, errors included:

```sh
wrath --json status
```

```text
{
  "approvals": 0,
  "devices": 2,
  "hub": {
    "address": "http://127.0.0.1:8787",
    "hub_id": "home",
    "name": "Wrath",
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
{"error":{"code":"unknown_device","message":"No device is called \"sofa\". Run `wrath devices` to see them all."}}
```

An error about one setting of an integration names it in `field`:

```text
{"error":{"code":"host_not_local","field":"host","message":"Enter an address on your home network, like 192.168.1.20."}}
```

With `--json` every command prints exactly one JSON document, errors included. When a command
printed something and then stopped (a routine read but not saved without `--yes`), that one
document holds both: what it read, `"ok": false` and the `error`.

`wrath --json watch` and `wrath --json dev watch` print one JSON object per line.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Done. |
| 1 | Failed, or the device can't do what was asked. |
| 2 | Usage: a mistyped command, a name that fits more than one device, or a change that is confirmed first (a lock, garage door, alarm or routine) with nobody at the terminal and no `--yes`. Nothing was sent or saved. |
| 3 | Can't reach the hub. |
| 4 | Not signed in, or not allowed. |
| 5 | Not found: no such device, routine, scene, approval or integration. |

`wrath dev adapter` keeps its own codes: 64 for a usage mistake, 2 when a package asks for
more than its previous version (`diff --fail-on-escalation`), 3 for a revoked package.

## When something is wrong

```text
Can't reach the hub at http://127.0.0.1:8787. Is wrathd running? Start it with `wrathd`, or pass --url if it runs somewhere else.
```

Start the hub, or pass the right `--url`.

```text
The hub at http://127.0.0.1:8787 did not accept this access token. On the hub's machine, run `wrathd token` to see the access token, then pass it with --token or set WRATH_TOKEN.
```

The token is wrong or was revoked.

## Every option

Each option of `wrath` and `wrathd`, command by command. `wrath <command> --help` and
`wrathd <command> --help` say the same.

**Home Assistant**

- `wrath import ha --url <HA_URL> [--token <TOKEN>] [--write-rooms <PATH>] [--force] [--json]`: [preview a move from Home Assistant](#preview-a-move-from-home-assistant).

**Hub commands** take these options:

- `wrath --url <URL>`: the hub's address; `WRATH_URL` sets it once. Without it, the hub on this computer.
- `wrath --token <TOKEN>`: an access token; `WRATH_TOKEN` sets it once. Without it, the hub's own token when the hub runs on this computer.
- `wrath --config <PATH>`: the hub's configuration file to find its address and token in, when it is not in one of the places `wrathd` looks.
- `wrath --temp-unit <UNIT>`: show temperatures in `fahrenheit` (default) or `celsius`. Set `WRATH_TEMP_UNIT` to keep your choice.
- `wrath --json`: JSON instead of text, errors too (see [For scripts](#for-scripts)).

**Devices**

- `wrath on`, `wrath off`, `wrath toggle`, `wrath set`, `wrath lock`, `wrath unlock`, `wrath open`, `wrath close`, `wrath arm`, `wrath disarm` take `--wait <seconds>`: how long to wait for the device to answer, or for someone to approve the change (60 unless you say).
- A lock, garage door, cover, valve or the alarm takes a change at once and gets there later, so `wrath` says what is true: `Garage Door is opening` until the device says it is open. At a terminal it then waits, up to `--wait` seconds and never more than 60, and says `Garage Door is open`, or `Garage Door is still opening` (exit 0) when it has not got there yet. A script is not kept waiting. With `--json` the answer carries `asked` (the state asked for) and `now` (the state the device reports now).
- `wrath on`, `wrath off`, `wrath toggle`, `wrath set`, `wrath lock`, `wrath unlock`, `wrath open`, `wrath close`, `wrath arm`, `wrath disarm` take `--yes`: send a change to a lock, garage door or the alarm without asking to confirm it first, for scripts.
- `wrath devices [--room <room>] [--kind <kind>] [--match <text>] [--unavailable]`: combine filters to narrow the list.
- `wrath history <device> [--bucket <size>] [--from <RFC3339>] [--to <RFC3339>] [--metric <name>]`: [recorded readings](#history-and-logs).
- `wrath devices move <device> --to <room>`, or `--no-room`: where the device is.
- `wrath devices rename <device> --to <name>`, or `--own-name` for its own name back.
- `wrath devices identify <device> --seconds <seconds>`: how long to blink or flash the device (1 to 60, default 10).

**Rooms, approvals, routines and scenes**

- `wrath rooms rename <room> --to <name>`; `wrath rooms remove <room> --yes` removes a room with devices without asking.
- `wrath approvals deny <id> --reason <reason>`: why, kept with the decision.
- `wrath routines add <sentence> --name <name>` gives it your name; `wrath routines add <sentence> --yes` saves it without asking.
- `wrath routines rename <routine> --to <name>`; `wrath routines remove <routine> --yes` removes it without asking.
- `wrath routines run <routine> --check-conditions`: run it only if its "only if" parts hold.
- `wrath scenes rename <scene> --to <name>`.
- `wrath watch --room <room>`: only activity in that room; `wrath watch --limit <N>` stops after that many lines.

**Local logs**

- `wrath logs` and `wrath logs errors` accept `--tail <N>`, `--level <level>`, `--grep <text>`, `--since <duration|RFC3339>` and `--export <path>` for [reading and exporting logs](#history-and-logs).
- Use `wrath logs` or `wrath logs errors` with `--clear`, `--enable` or `--disable` to clear saved entries or control collection.

**Integrations**

- `wrath integrations add <name> --set <key>=<value>`, `--found <id>`, `--secret-env <key>=<variable>`, `--secret-stdin <key>`: its settings, a device the hub found, and passwords or keys from an environment variable or standard input.
- `wrath integrations change <name> --set <key>=<value>`, `--clear <key>`, `--add <list>.<setting>=<value>`, `--remove <list>.<device>`, `--secret-env <key>=<variable>`, `--secret-stdin <key>`: change, clear, add or remove settings, devices and passwords.
- `wrath integrations remove <name> --yes` removes it without asking.

**Matter**

- `wrath matter add <code> --host <ip> --port <port>`: the device's local IPv4 or IPv6 address and Matter UDP port (5540 unless you say).
- `wrath matter share <node> --timeout-secs <seconds>`: how long the multi-admin commissioning window stays open, from 180 to 900 seconds (180 unless you say).
- `wrath matter remove <node> --yes`: remove this hub from the Matter device without asking.

**Plugins**

- `wrath plugins install <DIR> --data-dir <PATH>`, `wrath plugins list --data-dir <PATH>` and `wrath plugins remove <id> --data-dir <PATH>`: the hub's data folder, whose `plugins` folder they use (the one in the hub's `wrath.toml` unless you say).
- `wrath plugins install <DIR> --yes`: install an update that may reach more than the copy installed now, without asking.

**`wrathd`**

- `wrathd --config <PATH>`: the configuration file to use instead of the places `wrathd` looks (every `wrathd` command takes it).
- `wrathd init --output <PATH>`: the configuration file to write (`wrath.toml` unless you say); `wrathd init --data-dir <DIR>`: the folder for the hub's data (`~/.local/share/wrath` unless you say); `wrathd init --force`: replace a configuration file that is already there.
- `wrathd token --raw`: print only the token, for scripts.
- `wrathd backup create --output <PATH>` writes the backup there; `wrathd backup create --replace` replaces a backup already there, once the new one is complete.
- `wrathd backup create --passphrase-env <NAME>` reads the passphrase from that environment variable (`WRATH_BACKUP_PASSPHRASE` unless you say); `wrathd backup create --passphrase-stdin` reads it from standard input.
- `wrathd backup create --extra-key <NAME>=<PATH>`: another key file to keep in the backup (give it again for more); `wrathd backup create --json`: the result as JSON.
- `wrathd backup list --dir <DIR>`: the folder to look in.
- `wrathd backup verify --archive <PATH>`: the backup to check; `wrathd backup verify --passphrase-env <NAME>`, `wrathd backup verify --passphrase-stdin` and `wrathd backup verify --json` work as for `create`.
- `wrathd backup restore --archive <PATH>`: the backup; `wrathd backup restore --target-dir <DIR>`: the folder it goes into; `wrathd backup restore --config-out <PATH>`: where the configuration file goes; `wrathd backup restore --replace`: write over files already there.
- `wrathd backup restore --passphrase-env <NAME>`, `wrathd backup restore --passphrase-stdin` and `wrathd backup restore --json` work as for `create`.
- `wrathd vault seal-secret --name <NAME>` (the configuration reads it as `secret://<NAME>`), `wrathd vault seal-secret --kind <KIND>` (`api-key`, `bearer-token` or `password`), `wrathd vault seal-secret --adapter <ID>` (the integration that reads it), `wrathd vault seal-secret --allowed-host <HOST>` (where it may be sent, again for more) and `wrathd vault seal-secret --value-env <ENV>` (the variable holding it; standard input otherwise).
- `wrathd vault seal-oauth --name <NAME>`, `wrathd vault seal-oauth --adapter <ID>`, `wrathd vault seal-oauth --token-url <URL>`, `wrathd vault seal-oauth --allowed-host <HOST>`, `wrathd vault seal-oauth --client-id <ID>`, `wrathd vault seal-oauth --client-secret-env <ENV>` and `wrathd vault seal-oauth --refresh-token-env <ENV>`: an OAuth 2.0 sign-in, the same way.
- `wrathd access mint --id <ID>`, `wrathd access mint --role <ROLE>` (`admin`, `family`, `guest` or `agent`), `wrathd access mint --name <NAME>` and `wrathd access mint --json`: a token for a person or app (see [Security in plain words](security.md)).
- `wrathd access list --json`: the tokens as JSON; `wrathd access revoke --id <ID>`: take one back.

## Developer tools

`wrath dev` reaches the raw API: technical device paths, message types, events, access rules and
integration packages. `wrath dev --help` lists them. The everyday commands above are all most
people need.
