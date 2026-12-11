# The command line

`totem` controls your home from a terminal. It uses the same API as the app, with the same
access rules. It is installed with the hub; see [Install](install.md).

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
| `totem devices [--room <room>]` | Every device and its state. `--room "No room"` lists the devices in no room. |
| `totem devices move <device> --to <room>`, `totem devices move <device> --no-room` | Move a device to a room, or out of every room. |
| `totem devices rename <device> --to <name>`, `totem devices rename <device> --own-name` | Give a device a name, or its own name back. |
| `totem devices identify <device> [--seconds <seconds>]` | Blink or flash a device so you can find it (1 to 60 seconds, default 10). |
| `totem rooms` | Rooms and how many devices each has, and how many are in no room. |
| `totem rooms add <name>`, `totem rooms rename <room> --to <name>`, `totem rooms remove <room> [--yes]` | Make, rename or remove a room. Removing a room with devices asks first. |
| `totem on <device>`, `totem off <device>`, `totem toggle <device>` | Turn a device on or off. A toggle is decided by the hub, one at a time per device, so toggles sent together each flip it once; it needs routines turned on (`[flows]`). |
| `totem set <device> <setting> <value>` | Change brightness, temperature, position, volume, speed or color-temp, or a thermostat's mode (`totem set thermostat mode heat`: heat, cool, auto or off). |
| `totem lock <device>`, `totem unlock <device>` | Lock or unlock. |
| `totem open <device>`, `totem close <device>` | A garage door, shade, blind or valve. |
| `totem arm home\|away\|night`, `totem disarm` | The alarm. Name the alarm when you have more than one. |
| `totem routines`, `totem routines run <routine>` | List routines, or run one now. |
| `totem routines add "<sentence>"`, `totem routines on`, `off`, `remove <routine>` | Make a routine from a sentence; turn one on or off, or delete it. |
| `totem scenes`, `totem scenes save <name>`, `totem scenes activate <scene>`, `totem scenes rename <scene> --to <name>`, `totem scenes remove <scene>` | List, save, activate, rename or remove scenes. |
| `totem approvals`, `totem approvals allow <id>`, `totem approvals deny <id>` | Changes waiting for your approval. |
| `totem integrations` | Each integration and whether it is working. |
| `totem integrations available [<words>]`, `totem integrations found` | What the hub can add, and supported devices it found on your network. |
| `totem integrations add <integration> --set <key>=<value>` | Add an integration. See [Integrations](#integrations). |
| `totem integrations settings`, `change`, `off`, `on`, `remove <integration>` | See, change, turn off, turn on or remove one. |
| `totem integrations apple-home` | The code that adds the hub to the Apple Home app. |
| `totem matter parse <code>` | Inspect a Matter QR code (`MT:...`) or 11/21-digit manual pairing code offline. |
| `totem matter add <code> --host <ip> [--port <port>]`, `list`, `share <node>`, `remove <node> --yes` | Commission, list, share (multi-admin) and remove native Matter devices. Owner only. |
| `totem watch [--room <room>] [--limit <N>]` | What happens in your home, as it happens. Ctrl-C stops it, or `--limit` after that many lines. |
| `totem completions <shell>` | Tab completion for bash, zsh, fish, elvish or PowerShell. |

`totem --help` lists them all, and `totem <command> --help` explains one.

### Devices

```sh
totem devices
```

```text
Room     Device      State
Office   Lamp        On
Office   Desk strip  Not answering since 14:32
No room  Guest Mode  Off
No room  Sun         No data
```

A device its integration cannot reach reads "Not answering", with the time (by the home's
clock) it stopped answering; the day comes first when that was before today.

Name a device the way the app does: by its name, or as `Room/Name`, in any case. A shorter name
works when only one device matches it. A device in no room is named by its name alone. When
two devices in the same place share a name, `totem` lists them by their path (such as
`/helpers/hallway`), which works as a name too; renaming one, or moving it to another room,
tells them apart for good.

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

### Rooms

```sh
totem rooms add Office
totem devices move guest mode --to Office
totem devices rename guest mode --to Visitors
totem rooms rename office --to Study
totem rooms remove study --yes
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
`totem --json devices`), still finds it, unless another device is shown with that name: the
name a device is shown with wins. A device can't be given the own name of another device in
its room; if two devices there still share a name that way, both are offered and neither is
guessed. In an integration's own settings, two devices of the
same list can't have one name; the message names the one that has it.

`totem rooms remove` asks before it removes a room that has devices in it; `--yes` skips the
question, and without a terminal to ask in it stops with exit code 2 and says how to confirm.
See [Rooms and device names](rooms.md) for where rooms come from.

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
totem routines add "At sunset, turn on the porch light"
totem routines add "At 10 pm, turn off the porch light" --name "Porch off for the night"
totem routines off "porch light at sunset"
totem routines on "porch light at sunset"
totem routines remove "porch light at sunset" --yes
totem routines run "porch light for guests"
totem routines run "porch light for guests" --check-conditions
totem scenes save "Movie night"
totem scenes activate "movie night"
totem scenes rename "movie night" --to "Film night"
totem scenes remove "film night"
```

`totem scenes save` keeps how your devices are set right now, like **New scene** in the app. It
keeps what devices can be set to, not readings such as the weather:

```text
Saved Porch on: 2 devices. Bring it back with: totem scenes activate "Porch on"
```

`totem scenes activate` says how many devices it set, or, when some of it did not go through,
how many settings were applied and how many were refused.

`totem routines add` reads the sentence the way **Fill in** does in the app, against your own
devices, prints the steps it understood and asks before it saves. The routine is named from what
it does, like "Porch light at sunset"; `--name` gives it your own name. `--yes` saves without asking;
with `--json` it prints the steps as JSON. When it cannot place a word, or the hub cannot run
what the sentence asks, it says so in one sentence, saves nothing and exits with code 2:

```text
Totem read this as:
  When     At sunset
  Then     Turn on Porch Light
Saved the routine Porch light at sunset. It is on. See it with: totem routines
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
Sunrise and sunset  Running
Weather             Running
```

The states are explained in
[Troubleshooting](troubleshooting.md#what-the-integration-states-mean). Your own access token
and an `admin` token can add, change or remove integrations; other tokens cannot.

**What you can add.** `totem integrations available` lists every integration the hub can add.
Add words to search, or name one to see the settings it takes:

```sh
totem integrations available sunrise
```

```text
Integration         Id   Category  How it is added  State
Sunrise and sunset  sun  Other     Form             Not added

Sunrise and sunset: Sunrise and sunset times for your home, for routines.
Settings:
  latitude  Latitude (required, a number): Where your home is, for example 52.37. Your phone's map app shows it.
  longitude  Longitude (required, a number): Where your home is, for example 4.9.
Add it with: totem integrations add sun --set latitude=... --set longitude=...
```

**What the hub found.** `totem integrations found` lists supported devices that announced
themselves on your network. `--found <id>` adds one with its address filled in:

```text
Id          Name         Integration  Address     Model   State
f-3c1a9e20  Hall bridge  Philips Hue  192.0.2.10  BSB002  Not added

Add one with: totem integrations add --found <id>
```

**Add one.** Name the integration by its id or its name, and give each setting as
`--set <key>=<value>`:

```sh
totem integrations add sun --set latitude=52.37 --set longitude=4.90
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
it in with `--secret-stdin <key>`, or leave it out and `totem` asks for it without showing what
you type. Passwords are kept in the hub's vault and never printed.

```text
password is a password or key, so totem does not take it with --set, where it would stay in your shell history. Use --secret-env password=VARIABLE to read it from an environment variable, --secret-stdin password to read it from standard input, or leave it out to be asked.
```

A value the hub refuses is shown against its setting:

```text
host (Broker address): Enter an address on your home network, like 192.168.1.20.
```

**Bridges with a button.** Philips Hue and Lutron Caseta pair with a press of the button on the
bridge. In a terminal, `totem` says what to press and waits for Enter. From a script, it prints
the step and the command that goes on, then exits:

```text
Press the link button: Press the round button on top of the bridge, then run the command below.
When that is done, run: totem integrations continue p_0f1d9964aada
To stop, run: totem integrations cancel p_0f1d9964aada
```

If the bridge did not see the press, `totem integrations continue` says so and exits with code
1; press the button and run it again.

**See and change one.**

```sh
totem integrations settings sun
totem integrations change sun --set latitude=48.85
totem integrations off sun
totem integrations on sun
```

```text
Integration  Sunrise and sunset (sun)
Set up in    The app or totem
Turned       On

Settings
  latitude = 52.37
  longitude = 4.9
Changed Sunrise and sunset. It is running.
Turned off Sunrise and sunset.
Its settings are kept. Run `totem integrations on sun` to start it again.
Turned on Sunrise and sunset. It is running.
```

This works for an integration added with `totem` or the app (`Set up in  The app or totem`).
One set up in the hub's `totem.toml` file is changed there, and the hub restarted:
`totem integrations off`, `on` and `change` say so and change nothing.

A change keeps every setting it does not name, and saved passwords unless you give new ones.
A saved password or key belongs to the settings it was saved for: changing a device's type
drops one the new type does not use, and asks for the new type's own. To forget one, name it
with `--clear`, by device number or as `settings` lists it:

```sh
totem integrations change frigate --clear devices.1.token
```

One device of a list is removed by its name or number, and one is added at the end, without
typing the rest of the list again. Every `--add` for one list makes one device; its password is
`devices.new.password`:

```sh
totem integrations change helpers --remove switches.Kettle
totem integrations change tplink --add devices.name="Office plug" --add devices.host=192.168.1.30
```

**Remove one.** `totem` asks first. Without a person at the terminal, add `--yes`:

```sh
totem integrations remove sun --yes
```

```text
Removed Sunrise and sunset. Its settings, saved passwords and devices are gone.
```

**Apple Home.** `totem integrations add homekit` turns the Apple Home bridge on.
`totem integrations apple-home` then prints the pairing code and a QR code to scan in the Home
app; see [Apple Home](apple-home.md).

Integrations that need rules, people or a cloud sign-in are set up in the configuration file;
`totem integrations add` says so and names the guide. See
[Add your first devices](adding-devices.md#add-one-in-the-configuration-file).

### Matter

When the hub runs its native Matter controller, the hub's owner can commission, list, share
and remove Matter devices directly from the terminal. Family, guest and assistant tokens are
refused.

```sh
totem matter parse 3497-011-2332
totem matter add 3497-011-2332 --host 192.168.1.40 --port 5540
totem matter list
totem matter share 2 --timeout-secs 180
totem matter remove 2 --yes
```

`totem matter parse` works offline without a hub and checks the pairing code, printing its
discriminator, vendor and product ids (when carried) and discovery flags without printing the
setup passcode. `totem matter share` opens a timed multi-admin commissioning window and prints
a pairing code and `MT:` QR payload to paste into Apple Home, Google Home or another Matter
controller. `totem matter remove` asks first at a terminal, or requires `--yes` in scripts.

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

An error about one setting of an integration names it in `field`:

```text
{"error":{"code":"host_not_local","field":"host","message":"Enter an address on your home network, like 192.168.1.20."}}
```

With `--json` every command prints exactly one JSON document, errors included. When a command
printed something and then stopped (a routine read but not saved without `--yes`), that one
document holds both: what it read, `"ok": false` and the `error`.

`totem --json watch` and `totem --json dev watch` print one JSON object per line.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Done. |
| 1 | Failed, or the device can't do what was asked. |
| 2 | Usage: a mistyped command, a name that fits more than one device, or a change that is confirmed first (a lock, garage door, alarm or routine) with nobody at the terminal and no `--yes`. Nothing was sent or saved. |
| 3 | Can't reach the hub. |
| 4 | Not signed in, or not allowed. |
| 5 | Not found: no such device, routine, scene, approval or integration. |

`totem dev adapter` keeps its own codes: 64 for a usage mistake, 2 when a package asks for
more than its previous version (`diff --fail-on-escalation`), 3 for a revoked package.

## When something is wrong

```text
Can't reach the hub at http://127.0.0.1:8787. Is totemd running? Start it with `totemd`, or pass --url if it runs somewhere else.
```

Start the hub, or pass the right `--url`.

```text
The hub at http://127.0.0.1:8787 did not accept this access token. On the hub's machine, run `totemd token` to see the access token, then pass it with --token or set TOTEM_TOKEN.
```

The token is wrong or was revoked.

## Every option

Each option of `totem` and `totemd`, command by command. `totem <command> --help` and
`totemd <command> --help` say the same.

**Every `totem` command** takes these:

- `totem --url <URL>`: the hub's address; `TOTEM_URL` sets it once. Without it, the hub on this computer.
- `totem --token <TOKEN>`: an access token; `TOTEM_TOKEN` sets it once. Without it, the hub's own token when the hub runs on this computer.
- `totem --config <PATH>`: the hub's configuration file to find its address and token in, when it is not in one of the places `totemd` looks.
- `totem --json`: JSON instead of text, errors too (see [For scripts](#for-scripts)).

**Devices**

- `totem on`, `totem off`, `totem toggle`, `totem set`, `totem lock`, `totem unlock`, `totem open`, `totem close`, `totem arm`, `totem disarm` take `--wait <seconds>`: how long to wait for the device to answer, or for someone to approve the change (60 unless you say).
- A lock, garage door, cover, valve or the alarm takes a change at once and gets there later, so `totem` says what is true: `Garage Door is opening` until the device says it is open. At a terminal it then waits, up to `--wait` seconds and never more than 60, and says `Garage Door is open`, or `Garage Door is still opening` (exit 0) when it has not got there yet. A script is not kept waiting. With `--json` the answer carries `asked` (the state asked for) and `now` (the state the device reports now).
- `totem on`, `totem off`, `totem toggle`, `totem set`, `totem lock`, `totem unlock`, `totem open`, `totem close`, `totem arm`, `totem disarm` take `--yes`: send a change to a lock, garage door or the alarm without asking to confirm it first, for scripts.
- `totem devices --room <room>`: only the devices in that room.
- `totem devices move <device> --to <room>`, or `--no-room`: where the device is.
- `totem devices rename <device> --to <name>`, or `--own-name` for its own name back.
- `totem devices identify <device> --seconds <seconds>`: how long to blink or flash the device (1 to 60, default 10).

**Rooms, approvals, routines and scenes**

- `totem rooms rename <room> --to <name>`; `totem rooms remove <room> --yes` removes a room with devices without asking.
- `totem approvals deny <id> --reason <reason>`: why, kept with the decision.
- `totem routines add <sentence> --name <name>` gives it your name; `totem routines add <sentence> --yes` saves it without asking.
- `totem routines rename <routine> --to <name>`; `totem routines remove <routine> --yes` removes it without asking.
- `totem routines run <routine> --check-conditions`: run it only if its "only if" parts hold.
- `totem scenes rename <scene> --to <name>`.
- `totem watch --room <room>`: only activity in that room; `totem watch --limit <N>` stops after that many lines.
- `totem logs --tail <N>`, `totem logs --export <PATH>`, `totem logs --clear`, `totem logs --enable` and `totem logs --disable`: inspect, export, clear or toggle the hub's local error logs (the same options work under `totem logs errors --tail <N>`, `totem logs errors --export <PATH>`, `totem logs errors --clear`, `totem logs errors --enable` and `totem logs errors --disable`).

**Integrations**

- `totem integrations add <name> --set <key>=<value>`, `--found <id>`, `--secret-env <key>=<variable>`, `--secret-stdin <key>`: its settings, a device the hub found, and passwords or keys from an environment variable or standard input.
- `totem integrations change <name> --set <key>=<value>`, `--clear <key>`, `--add <list>.<setting>=<value>`, `--remove <list>.<device>`, `--secret-env <key>=<variable>`, `--secret-stdin <key>`: change, clear, add or remove settings, devices and passwords.
- `totem integrations remove <name> --yes` removes it without asking.

**Matter**

- `totem matter add <code> --host <ip> --port <port>`: the device's local IPv4 or IPv6 address and Matter UDP port (5540 unless you say).
- `totem matter share <node> --timeout-secs <seconds>`: how long the multi-admin commissioning window stays open, from 180 to 900 seconds (180 unless you say).
- `totem matter remove <node> --yes`: remove this hub from the Matter device without asking.

**Plugins**

- `totem plugins install <DIR> --data-dir <PATH>`, `totem plugins list --data-dir <PATH>` and `totem plugins remove <id> --data-dir <PATH>`: the hub's data folder, whose `plugins` folder they use (the one in the hub's `totem.toml` unless you say).
- `totem plugins install <DIR> --yes`: install an update that may reach more than the copy installed now, without asking.

**`totemd`**

- `totemd --config <PATH>`: the configuration file to use instead of the places `totemd` looks (every `totemd` command takes it).
- `totemd init --output <PATH>`: the configuration file to write (`totem.toml` unless you say); `totemd init --data-dir <DIR>`: the folder for the hub's data (`~/.local/share/totem` unless you say); `totemd init --force`: replace a configuration file that is already there.
- `totemd token --raw`: print only the token, for scripts.
- `totemd backup create --output <PATH>` writes the backup there; `totemd backup create --replace` replaces a backup already there, once the new one is complete.
- `totemd backup create --passphrase-env <NAME>` reads the passphrase from that environment variable (`TOTEM_BACKUP_PASSPHRASE` unless you say); `totemd backup create --passphrase-stdin` reads it from standard input.
- `totemd backup create --extra-key <NAME>=<PATH>`: another key file to keep in the backup (give it again for more); `totemd backup create --json`: the result as JSON.
- `totemd backup list --dir <DIR>`: the folder to look in.
- `totemd backup verify --archive <PATH>`: the backup to check; `totemd backup verify --passphrase-env <NAME>`, `totemd backup verify --passphrase-stdin` and `totemd backup verify --json` work as for `create`.
- `totemd backup restore --archive <PATH>`: the backup; `totemd backup restore --target-dir <DIR>`: the folder it goes into; `totemd backup restore --config-out <PATH>`: where the configuration file goes; `totemd backup restore --replace`: write over files already there.
- `totemd backup restore --passphrase-env <NAME>`, `totemd backup restore --passphrase-stdin` and `totemd backup restore --json` work as for `create`.
- `totemd vault seal-secret --name <NAME>` (the configuration reads it as `secret://<NAME>`), `totemd vault seal-secret --kind <KIND>` (`api-key`, `bearer-token` or `password`), `totemd vault seal-secret --adapter <ID>` (the integration that reads it), `totemd vault seal-secret --allowed-host <HOST>` (where it may be sent, again for more) and `totemd vault seal-secret --value-env <ENV>` (the variable holding it; standard input otherwise).
- `totemd vault seal-oauth --name <NAME>`, `totemd vault seal-oauth --adapter <ID>`, `totemd vault seal-oauth --token-url <URL>`, `totemd vault seal-oauth --allowed-host <HOST>`, `totemd vault seal-oauth --client-id <ID>`, `totemd vault seal-oauth --client-secret-env <ENV>` and `totemd vault seal-oauth --refresh-token-env <ENV>`: an OAuth 2.0 sign-in, the same way.
- `totemd access mint --id <ID>`, `totemd access mint --role <ROLE>` (`admin`, `family`, `guest` or `agent`), `totemd access mint --name <NAME>` and `totemd access mint --json`: a token for a person or app (see [Security in plain words](security.md)).
- `totemd access list --json`: the tokens as JSON; `totemd access revoke --id <ID>`: take one back.

## Developer tools

`totem dev` reaches the raw API: technical device paths, message types, events, access rules and
integration packages. `totem dev --help` lists them. The everyday commands above are all most
people need.
