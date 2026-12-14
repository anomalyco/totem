# Configuration reference

The hub reads one file, `wrath.toml`, when it starts. This page covers the hub's own sections.
Device integrations are in the [integrations reference](integrations.md).

- `wrathd check` validates the file, and every other file the hub reads (see
  [Files you may edit by hand](#files-you-may-edit-by-hand)), and lists what will start. Run it
  after every edit.
- The hub never writes to this file. Restart the hub to apply a change.
- An empty file is valid: every setting takes its default. `wrathd check` and the start screen
  then say that the defaults are in use and where the data lives, so a file emptied by accident
  is noticed before the hub starts a new, empty home in another folder.
- Integrations you add from the app are saved separately, one file each, in
  `<data_dir>/integrations/`. If `wrath.toml` also has a section for the same integration,
  `wrath.toml` wins and the app shows that integration as set in the hub's config file. The one
  exception is helpers: switches added from the app are used beside a `[helpers]` section (see
  [Helpers](integrations.md#helpers)).
- A setting the hub does not know is an error, and `check` lists the settings that are allowed.
- Passwords and keys never go in the file. Write `"${VARIABLE}"` to read one from the
  environment, or `"secret://<name>"` for one saved in the vault. A section with
  `enabled = false` never needs its variables.
- Every example here is loaded by the hub's own configuration loader in an automated test.
- Everything the hub writes goes in its data folder, `data_dir`, unless you name another place.
  A relative path in the file is read from the folder `wrath.toml` is in, never from the folder
  you start the hub in, so starting the hub from anywhere opens the same home.

For where the file lives, see [First run and signing in](first-run.md#where-the-hub-looks-for-its-configuration).

### Upgrading from a version that kept data in the starting folder

Earlier versions kept `state.db` and the vault in `wrath-data/` inside the folder the hub was
started from when the file did not name them. The first time this version starts (or runs
`wrathd token`, `vault` or `access`) it finds them there, moves them into the data folder and
says so. It never replaces a file already in the data folder: if both exist it uses the one in
the data folder and tells you where the older copy is. `wrathd check` shows both places before
anything moves.

## Files you may edit by hand

Besides `wrath.toml`, the hub keeps a few plain TOML files in its data folder that you may open
and change:

| File | What it holds | The hub writes it when |
| --- | --- | --- |
| `<data_dir>/integrations/<id>.toml` | One integration added from the app or with `wrath integrations` | you add, change or remove that integration |
| `<data_dir>/config/rooms.toml` | Your rooms, which room each device is in, the names you gave devices | you add, rename or remove a room, or move or rename a device |
| `<data_dir>/config/home.toml` | The home's name, time zone and units | a tool or assistant changes them through the API |
| `<data_dir>/config/flows/<id>.toml` | One routine written through the API | that routine is saved or removed through the API |

Routines and scenes you make in the app or with `wrath routines` and `wrath scenes` are kept in
the hub's database, not in these files: change them in the app or with the `wrath` command.
`home.toml` and the `flows/` folder exist only once something has written them.

**When the hub reads them.** All of them when it starts, and the files win: an edit made while
the hub is stopped is used, and a routine file you add is loaded. While the hub runs it reads
`home.toml`, `rooms.toml` and the routine files again each time it needs them, so an edit there
is used at once. An edit to an integration's file is used at the next start: `wrath status` says
which ones changed since the hub read them, so run `wrathd check`, then restart the hub.

**When the hub cannot use an edit.** It never replaces your file with an empty or default one,
leaves the file exactly as you wrote it, and one bad file never takes the others down:

- a routine file or an integration's file the hub cannot use turns off only that routine or
  integration;
- a `rooms.toml` it cannot use leaves the hub running with no rooms loaded: every device shows
  in No room, `wrath status` and `wrath rooms` say why, and a change to rooms is refused rather
  than written over the file;
- a `home.toml` it cannot use leaves the home's settings unloaded.

`wrathd check` names each such file, the line where the file gives one and the problem in one
sentence, and exits with status 2. A file that is a folder or that the hub may not read is
reported the same way, never skipped.

**When the hub writes a file you changed.** Before the hub writes or deletes one of these files
whose contents are not what it last read or wrote, or that it could not read, it keeps your
version beside it as `<name>.kept-<date and time>`, for example
`rooms.toml.kept-2026-12-05-103000` (the time is UTC). The answer to the command that made the
change, the hub's log and `wrath status` say so, and `wrathd check` lists every kept copy until
you delete it. A kept copy is never read as settings. A file in the way that is a folder or a
link is never written over: the change is refused and says why.

**A file from a newer hub.** A file whose top-level `version` setting is above 1 was written by a
newer Wrath. This hub refuses it with a sentence saying so; it never loads it half understood,
and never writes over it without keeping your copy first. The same goes for `wrath.toml`.

## Hub

`[daemon]`. Where the hub listens and keeps its data.

```toml
[daemon]
bus_id = "home"
bind_addr = "0.0.0.0:8787"
data_dir = "/var/lib/wrath"
log_level = "info"
log_format = "json"
ui_dir = "/opt/wrath/ui"
allowed_hosts = ["wrath.home.arpa"]
time_zone = "Europe/Amsterdam"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `bus_id` | `"wrath"` | The hub's name. Linked hubs use it to tell each other apart. |
| `bind_addr` | `"127.0.0.1:8787"` | Where the app connects. `127.0.0.1` is this computer only; `0.0.0.0` is every network this computer is on. |
| `data_dir` | `"wrath-data"` next to `wrath.toml` | The data folder, such as `/var/lib/wrath`. A relative folder is read from the folder `wrath.toml` is in. |
| `state_db` | `<data_dir>/state.db` | The file with your devices, rooms, routines and access. Leave it out so it stays in `data_dir`; backups need it there. |
| `root_token_file` | `<data_dir>/access-token` | Where the access token is kept. Created on first start. |
| `root_token` | none | Use an access token from the environment instead, as `"${VARIABLE}"`. |
| `log_level` | `"info"` | `"error"`, `"warn"`, `"info"`, `"debug"` or `"trace"`. |
| `log_format` | `"human"` | `"human"` or `"json"` (one JSON object per line). |
| `ui_dir` | found next to `wrathd` | The web app's folder. |
| `allowed_hosts` | `[]` | Names you open the hub by, besides `localhost` and addresses such as `192.168.1.20`. Add `":443"` or another port to allow a name on that port only. The hub refuses a request for any other name, so a web page cannot reach it by pointing its own name at your hub. See [Security](security.md#which-names-the-hub-answers-to). |
| `safety_profile` | `"standard"` | `"side_by_side_readonly"` lets only integrations that read start, and keeps Home Assistant read only. |
| `keep_camera_events` | `false` | Keep camera detections and doorbell rings in history. Off, they reach routines and the app as they happen and are never stored. See [Security](security.md#camera-detections-and-doorbell-rings). |
| `time_zone` | this computer's | The home's time zone, by its name in the time zone database, such as `"Europe/Amsterdam"` or `"America/New_York"`. "At 7 AM" and weekdays in routines, the days in Activity and in `wrath`, and the energy integration's days are all read in it, with daylight saving. The zones are built into the hub, so it needs no network for them. `wrath status` shows the zone in use. A name the hub does not know stops `wrathd check` and the hub with that reason. See [Routines and scenes](routines-and-scenes.md#when-routines-run). |

## Vault

`[vault]`. An encrypted file for the passwords and keys your integrations use. Save values with
`wrathd vault seal-secret` and list them with `wrathd vault list`; values are never shown.

By default the vault is locked with a key file, `<data_dir>/vault.key`, created on first start.
You can use a passphrase from the environment instead. Choose before the first start: a vault
locked with the key file cannot be opened with a passphrase later.

```toml
[vault]
enabled = true
path = "/var/lib/wrath/vault.bin"
passphrase = "${WRATH_VAULT_PASSPHRASE}"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `enabled` | off | Turn the vault on. The starter configuration turns it on. |
| `path` | `<data_dir>/vault.bin` | The vault file. Leave it out so it stays next to `vault.key`; backups need it there. |
| `passphrase` | none | `"${VARIABLE}"`. Without it, the hub uses `vault.key`. |

## Activity history

`[recorder]`. Keeps the history shown under Activity.

```toml
[recorder]
enabled = true
max_age_days = 90
```

| Setting | Default | What it does |
| --- | --- | --- |
| `db_path` | `<data_dir>/recorder.db` | The history file. |
| `max_age_days` | `30` | Forget entries older than this. |
| `max_events` | `1000000` | Keep at most this many entries. |
| `purge_interval_secs` | `3600` | How often old entries are removed. |

## Clock

`[clock]`. Ticks that drive routines and integrations that read devices on a timer. Keep the
`minute` schedule from the starter configuration.

```toml
[clock]
enabled = true

[[clock.schedules]]
name = "minute"
interval_ms = 60000
emit_on_start = false
```

| Setting | Default | What it does |
| --- | --- | --- |
| `name` | none | The schedule's name. Routines at a time of day listen to every schedule. |
| `interval_ms` | none | How often it ticks, in milliseconds. Without it, the schedule ticks only when the hub sends one. |
| `emit_on_start` | `false` | Tick as soon as the clock starts, before the hub has finished starting. Routines do not act on such a tick: they wait for the hub to finish starting. |

Whatever these settings, the hub ticks every schedule once when it has finished starting, so a
routine whose time came while the hub was down or starting is seen to then. The sun also gets a
tick as it starts, so it reports where it is at once. See
[Routines and scenes](routines-and-scenes.md#when-routines-run).

## Routines and scenes

`[flows]`. Runs routines and scenes. See [Routines and scenes](routines-and-scenes.md).

| Setting | Default | What it does |
| --- | --- | --- |
| `enabled` | off | The starter configuration turns it on. |
| `definitions` | none | Routines written in this file. The configuration the hub writes on first start has `definitions = []`; delete that line before you add a `[[flows.definitions]]` entry. |
| `max_concurrent_requests` | `64` | How many actions may be in progress at once. |

The hub keeps the last time each routine at a time of day was due in
`<data_dir>/routine-times.json`, so a time missed while it was down is found, and none runs
twice. If it is missing or cannot be read, no time counts as missed on that start.

## Device discovery

`[discovery]`. Looks for supported devices on your network with mDNS and SSDP. Active search is on
by default (`search = true`), so the hub sends bounded local queries and reports what it finds; set
`search = false` to listen passively only. It never adds anything automatically.

```toml
[discovery]
enabled = true
mdns = true
ssdp = true
search = true
```

| Setting | Default | What it does |
| --- | --- | --- |
| `mdns` | `true` | Look for devices that announce themselves with mDNS (Bonjour). |
| `ssdp` | `true` | Look for devices that announce themselves with SSDP (UPnP). The starter turns it off. |
| `search` | `true` | Send bounded active mDNS and SSDP queries on the local network so quiet devices answer sooner. Set to `false` to listen passively only. |
| `max_active_candidates` | `128` | How many found devices to keep track of. |

## Matter

`[matter]`. Trust directories for the hub's built-in native Matter controller (`mode = "native"`).
For sidecar mode and general Matter settings, see [Matter](integrations.md#matter).

```toml
[matter]
enabled = true
mode = "native"
paa_trust_dir = "/var/lib/wrath/matter/paa"
cd_trust_dir = "/var/lib/wrath/matter/cd"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `paa_trust_dir` | none | Folder of Matter Product Attestation Authority (PAA) root certificates (`.der` and `.pem`) verified when commissioning devices in `"native"` mode. Commissioning a new device needs one; already-commissioned devices keep working without it. Relative paths resolve from `wrath.toml`'s folder, and `wrathd check` verifies that every certificate loads cleanly. |
| `cd_trust_dir` | none | Optional folder of Matter Certification Declaration (CD) signing certificates (`.der` and `.pem`) for `"native"` mode. Relative paths resolve from `wrath.toml`'s folder. |

For Matter over Thread, the hub must accept the border router's IPv6 route information
options (RFC 4191). On Linux without NetworkManager, set `accept_ra=1` and
`accept_ra_rt_info_max_plen=64` under `net.ipv6.conf.<interface>` on the interface
that receives the router advertisements. If `wrath matter list` shows
`Offline (no route)`, check the route to the displayed address. The native controller
looks up offline nodes on the local network every 30 seconds and saves a new address
only after authenticating the node.

## Guided setup

`[setup]`. Step-by-step pairing for some integrations, driven through the API. Off by default.
The app's add screens do not need it: they pair Philips Hue and Lutron Caseta with this turned
off.

```toml
[setup]
enabled = true
```

| Setting | Default | What it does |
| --- | --- | --- |
| `allowed_cidrs` | home network ranges | Which addresses pairing may contact. |
| `max_active_flows` | `32` | How many pairings may run at once. |

## Home layout files

`[config]`. Lets tools and assistants read and change the files in `<data_dir>/config`
(`home.toml`, `rooms.toml` and the routine files in `flows/`) through the API. The hub keeps your
rooms, where you put devices and their names in `rooms.toml` in this folder whether or not
`[config]` is turned on (see [Rooms and device names](rooms.md)). Every change is also kept as a
numbered copy in `history/`. You may edit these files by hand too: see
[Files you may edit by hand](#files-you-may-edit-by-hand).

```toml
[config]
enabled = true
```

| Setting | Default | What it does |
| --- | --- | --- |
| `root` | `<data_dir>/config` | The folder. Must be a full folder name and not the data folder itself. |

## Backups

`[backup]`. Lets apps and routines make and check encrypted backups through the API. You do not
need it for `wrathd backup`, which works on its own; see [Backup and restore](backup-and-restore.md).
It needs the state file and the vault in the data folder, where they are when you leave
`state_db` and `[vault] path` out.

```toml
[daemon]
data_dir = "/var/lib/wrath"

[vault]
enabled = true

[backup]
enabled = true
passphrase = "${WRATH_BACKUP_PASSPHRASE}"
retention_keep = 7
```

| Setting | Default | What it does |
| --- | --- | --- |
| `passphrase` | none | `"${VARIABLE}"`, at least 12 characters. Required. |
| `archive_dir` | `<data_dir>/backups` | Where backups go. |
| `retention_keep` | `5` | How many of the newest backups to keep. |
| `include_recorder` | `false` | Also back up activity history. |
| `restore_roots` | none | Folders a restore through the API may write to. Empty means restore through the API is refused. |

## Diagnostics

`[diagnostics]`. Watches for devices that stop reporting and can produce a support bundle with
all secrets removed. It only observes.

```toml
[diagnostics]
enabled = true
```

| Setting | Default | What it does |
| --- | --- | --- |
| `stale_after_ms` | `300000` | A device quiet this long (5 minutes) is marked stale. |
| `offline_after_ms` | `1800000` | A device quiet this long (30 minutes) is marked offline. |

## Linked hubs

`[federation]`. Links two Wrath hubs, for example one in your house and one in a cabin, so one
shows the other's devices. One hub listens (`[federation.hub]`), the other connects to it
(`[federation.edge]`). Both are off by default. You set them up in this file, because linking
needs an access token from the other hub; they are not in the app's list.

On the main hub:

```toml
[federation.hub]
enabled = true
bind_addr = "0.0.0.0:8790"

[[federation.hub.peers]]
principal = "/principals/cabin"
mount_prefix = "/cabin"
remote_prefix = "/home"
```

On the other hub, with an access token from the main hub (`wrathd access mint`) in
`WRATH_LINK_TOKEN`:

```toml
[federation.edge]
enabled = true
hub_url = "wss://192.168.1.40:8790/federation"
bearer_token = "${WRATH_LINK_TOKEN}"
local_prefix = "/home"
remote_prefix = "/main"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `hub.bind_addr` | `"127.0.0.1:8790"` | Where the main hub listens for linked hubs. |
| `hub.peers` | none | Each linked hub: its access ID and where its devices appear. |
| `edge.hub_url` | none | The main hub's address. Use `wss://` across networks. |
| `edge.bearer_token` | none | The access token, as `"${VARIABLE}"`. |
