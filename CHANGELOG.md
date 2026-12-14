# Changelog

All notable changes to Wrath are listed here, newest first. Versions follow
[Semantic Versioning](https://semver.org).

## 0.1.0 (not yet released)

The first version.

### The hub

- `wrathd` sets itself up on first start: configuration, data folder, access token and vault
  key, with no environment variables. It listens on `127.0.0.1:8787` until you change it.
- `wrathd check`, `token`, `homekit`, `backup`, `vault` and `access` commands.
- An integration that fails is marked as not working, retried from 5 seconds up to every 5
  minutes, and never stops the hub. Activity history, routines and the clock no longer stop the
  hub either.
- Integrations report their own connection. When some of an integration's devices stop
  answering, its status says how many.
- Error messages and log lines are written in plain words.
- Encrypted backups, which include the integrations added from the app and your rooms.

### Rooms

- Make, rename and remove rooms, move a device into a room or out of every room, and give a
  device your own name or its own name back: from `wrath` and the HTTP API
  (`POST /v1/rooms`, `PATCH` and `DELETE /v1/rooms/{id}`, `PUT /v1/devices/{id}/room`,
  `PATCH /v1/devices/{id}`). The hub's own token and `admin` and `family` members may change
  rooms; `guest` and `agent` tokens may not.
- A device is in the room you put it in, else the room its integration knows (Home Assistant
  areas, Hue rooms, Lutron areas, room presence, `/home/<room>/` devices), else in no room. An
  integration's name is never a room: Helpers, Astronomy and Weather are no longer rooms.
- Rooms you make stay when they are empty, in the order you made them. Removing a room puts its
  devices in no room for good.
- Rooms and names are kept in `rooms.toml` in the data folder's `config` folder, survive a
  restart and are backed up and restored. The hub publishes them as the retained
  `home.layout@1` event at `/system/home/layout` when it starts and after every change.
- `GET /v1/devices` gives each device `room_id`, `room_source` and `own_name`; `room` is `null`
  for a device in no room. `GET /v1/rooms` lists empty rooms too.
- One rule decides a device's room and name everywhere: the hub, `wrath`, routines ("Motion in
  the office"), assistants, and the app through the shared `wrath-routines` crate.

### Integrations

- 53 integrations. 40 are added from the app: 38 with a form, and Philips Hue and Lutron
  Caseta by pressing the button on the bridge. 13 are set up in the configuration file.
- WiZ lights and plugs are found and controlled on the home network with no account; a light
  entered by address is listed at once and takes its place when it answers.
- Helpers: on and off switches that live in the hub are added with a form, one name each.
- Integrations added from the app can be changed, turned off and removed there, with no
  restart. Removing one removes its devices.
- Lutron Caseta pairs from the app with no certificate files: the hub keeps the certificates in
  the vault.
- Insteon's modem is chosen from the serial ports the hub sees.
- Cameras: add as many ONVIF cameras as you have, from the app (**Add another device**) or the
  configuration file, each with its own name, address, port and password. A camera that is off
  or refuses its password shows as offline with the reason while the others keep working, and
  removing one leaves the others running. A camera's password is only sent to that camera. A
  configuration with one camera keeps working unchanged.
- The Apple Home bridge offers every device it can show by default (`scope = "/**"`).
- Integrations that report the same kind of reading now report it the same way, so any of them
  can run together on one hub (WLED, TP-Link and Zigbee lights, Cameras and Frigate could not):
  a blind's position from 0 closed to 1 open, colour saturation from 0 to 1, button presses as
  `press`, `double_press`, `long_press` and the like, media volume from 0 to 1 with `playing`,
  `paused`, `idle` and `off`, and one shape for a doorbell ring.
- Camera detections and doorbell rings are no longer kept in history by default, for every
  camera integration alike. `keep_camera_events = true` under `[daemon]` keeps them. See
  [Security](docs/security.md#camera-detections-and-doorbell-rings).
- Helpers: a utility meter on a power reading counts the energy used over time, in kWh. It
  used to add up the change in watts.
- History recorded before these changes is kept as it was recorded and is not converted:
  HomeKit blinds' positions and HomeKit television volume are whole percent (40, not 0.4);
  Tuya, Zigbee and HomeKit light saturation is percent; WLED colour is `h`, `s` and `v`;
  Zigbee remote presses use the remote's own words (`single`, `double`, `hold`), HomeKit presses
  are `{event, index}`, and ESPHome button presses sent to a device appear as `button@1`;
  HomeKit televisions' states are `play`, `pause` and `stop`; HomeKit doorbell rings are
  `{event, volume, muted}`; Frigate, Nest and UniFi Protect detections and rings stay in
  history; a utility meter on a power reading shows a total in `W` that is not energy.
- Genie Aladdin Connect: the sign-in it reads by default is `secret://aladdin_oauth`, the name
  `wrathd vault seal-oauth --adapter /adapters/aladdin --name aladdin_oauth` saves. The old
  default, `secret://vault/aladdin`, was a name the vault cannot hold, so the integration never
  started. `wrathd check` and the hub now name the setting to fix for a sign-in or key name the
  vault cannot hold, an `api_mode` other than `legacy_rest`, `genie_oauth2` or
  `genie_mobile`, `allowed_hosts` that leave out the service's host, and a
  `confirm_timeout_secs` over 60. `wrathd check` gives the `seal-oauth` command for a Genie
  sign-in that is not saved, and an expired or missing sign-in says to sign in again.
- Native Matter (`[matter] mode = "native"`) and native Zigbee (`[zigbee] mode = "native"`,
  connecting to a strictly local `stream_addr` serial-over-TCP EZSP bridge) modes backed by the
  encrypted vault (`SecretKind::RadioKey`), alongside the default sidecar and Zigbee2MQTT modes.
- HomeKit bridge and controller pairings seal directly into the vault when enabled (migrating
  existing plaintext files automatically), and HomeKit controllers receive live `_hap._tcp` mDNS
  refreshes.
- ESPHome `_esphomelib._tcp` mDNS advertisements are parsed into validated local node records with
  TXT metadata and Noise encryption flags, rejecting non-local IP addresses.
- MQTT supports TLS (`tls = true` and `ca_pem_path`), skips Zigbee2MQTT bridge duplicates by
  default when `[zigbee]` runs in Z2M mode (`skip_z2m_bridge_devices`), and enforces
  `SafetyClass::Critical` on legacy `lock.command.request@1` and `cover.command.request@1` schemas.
- Pairing a Philips Hue bridge from the app keeps the bridge's certificate in the vault, so the
  bridge stays pinned afterwards with no certificate file to save.
- Smart TVs adds Hisense TVs running Vidaa (`dialect = "vidaa"`): power off, volume, inputs, apps
  and remote keys, paired once with the code the TV shows. Tested on a simulated TV only.
- Philips Hue keeps pinned HTTPS by default and adds an explicit `allow_insecure_http = true`
  opt-in for local `http://` bridges or emulators.
- Helpers adds device proxies (`[[helpers.proxies]]`) with fallback targets and linear or invert
  transforms, plus cycle detection in `wrathd check`.
- Sandboxed PsychoScript JavaScript plugins (`wrath-plugin-host`) run inside the hub with
  manifest-checked capabilities and local verification commands.
- Run in a real home on real equipment: Insteon, Philips Hue, Lutron Caseta, Home Assistant,
  weather, and sunrise and sunset. All other integrations (including Genie Aladdin Connect, native
  Matter mode, and native Zigbee mode) have been tested against simulated devices and protocol test
  vectors rather than physical hardware.

### Routines and scenes

- Triggers on sunrise and sunset, up to two hours before or an hour after, on chosen days of
  the week; on a time of day; and on devices, motion and vacancy.
- Conditions on a time window, daylight or dark, and another device's state.
- Actions on devices, including colors and white temperature, scenes, waits and notifications.
- Run a routine now, with or without checking its conditions.
- Rename a scene. Routines follow the scene by reference.
- `wrath routines add "<sentence>"` makes a routine from a sentence, read by the same reader as
  the app, and `wrath routines on`, `off` and `remove` change one. The reader is now the shared
  `wrath-routines` crate.

### The app

- One app for the web and macOS: Home, Activity, Routines and Settings, with a demo home.
- Settings, Integrations adds, changes, turns off and removes integrations, lists devices found
  on your network, and shows each integration's health in words.
- Approvals reloaded from the hub say what they change and can be allowed.
- The light or dark appearance is saved.
- `apps/wrath-ui/macos/bundle.sh` builds `Wrath.app`.

### The command line

- `wrath` everyday commands in the app's words: `status`, `devices`, `rooms`, `on`, `off`,
  `toggle`, `set`, `lock`, `unlock`, `open`, `close`, `arm`, `disarm`, `routines`, `scenes`,
  `approvals`, `integrations`, `watch` and `completions`. The raw API moved under `wrath dev`.
- On the hub's own computer it needs no flags, and it defaults to port 8787.
- `--json` for scripts, and documented exit codes.
- `wrath integrations` adds, changes, turns off and removes integrations, the way the app
  does: `available`, `found`, `add`, `continue` and `cancel` for bridges that pair with a
  button, `settings`, `change`, `off`, `on`, `remove` and `apple-home`. Passwords come from an
  environment variable, standard input or a prompt, never from the command line.
- `wrath scenes save` saves how the devices are set now as a new scene.
- `wrath rooms add`, `rename` and `remove` (it asks before removing a room with devices;
  `--yes` skips the question), and `wrath devices move` (`--to <room>` or `--no-room`) and
  `rename` (`--to <name>` or `--own-name`). `wrath rooms` and `wrath devices` show No room.
- `wrath-mcp` gives an assistant tools for devices, rooms, routines, scenes and approvals, with
  its own access token, the same approval rules, and live SEP-3415 push events and resource
  subscriptions.

### Documentation and packaging

- A user guide in `docs/`, a starter configuration `wrath.example.toml`, and a test that loads
  every configuration example in the docs with the hub's own configuration loader.
- The README is a set of steps to set up a home from the command line, with a short list of
  the most used integrations; `docs/integrations.md` opens with an index of all of them.
  Tests check both lists against the hub's catalog, and parse every `wrath` and `wrathd`
  command the docs show with the real command-line definitions.
- A root `install` script for macOS and Linux (detecting architecture, verifying SHA-256
  checksums, installing `~/.wrath` atomically, and optionally installing signed `Wrath.app` with
  `--app`), plus a Docker image, Compose file, and `deploy/install.sh` / `deploy/uninstall.sh` for
  a systemd service.
- License files, a security policy and a continuous integration workflow.
