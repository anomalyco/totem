[![ci](https://github.com/anomalyco/totem/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/anomalyco/totem/actions/workflows/ci.yml) [![License: MIT or Apache 2.0](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-blue.svg)](#license)

# Totem

Totem is a home hub that runs on your own computer and brings your devices under one app, one command line and one API.

![The Totem app showing the demo home](docs/images/home-light.png)

**Use this to** set up a home hub on your own computer and bring its devices under one app, command line and API. Follow the steps in order. Each says what you should see, and what to do when you do not.

**You need** a Mac or Linux computer that stays on, with [Rust](https://rustup.rs), `git`, a C compiler and `python3`, about 5 GB of free disk space, and an internet connection for the build.

**A person is needed for** what an agent cannot do: pressing the button on a Philips Hue or Lutron bridge when asked, scanning the Apple Home code with a phone, opening the sign-in link, choosing the backup passphrase, and approving changes to locks, garage doors and the alarm.

## Set up a home

**1. Install the hub.** The first build takes several minutes. To use Docker or a Linux service instead, see [Install with Docker](docs/install-docker.md) or [Install as a service](docs/install-systemd.md).

```sh
git clone https://github.com/anomalyco/totem.git && cd totem
cargo install --locked --path crates/totem-daemon
cargo install --locked --path crates/totem-cli
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.130
apps/totem-ui/web/build.sh "${CARGO_HOME:-$HOME/.cargo}/share/totem/ui"
```

You should see: `Installed package` three times, then `Built the web app`. If not: install the compiler or `python3` the error names; see [Install from source](docs/install.md).

**2. Start the hub** in the background, with its messages in a log file.

```sh
nohup totemd > ~/totemd.log 2>&1 &
sleep 5
cat ~/totemd.log
totem status
```

You should see: `Totem 0.1.0 is running`, where it put its configuration, token and vault key, then `Status        Running`. If not: the log names the problem, and `totemd check` explains a configuration error.

**3. Sign in to the app.** The person runs `totemd token` in their own terminal and opens the sign-in link it prints in a browser on this computer. An agent does not run it: the token it prints controls the home. If the page says the app is not installed, repeat the last line of step 1.

**4. See what the hub found on the network, then add integrations.** Use the home's own latitude and longitude.

```sh
totem integrations found
totem integrations available
totem integrations add sun --set latitude=52.37 --set longitude=4.90
totem integrations add weather --set latitude=52.37 --set longitude=4.90
```

You should see: the devices found, each with an `Id`, or `Nothing found on your network yet`; then `Added Sunrise and sunset. It is running.`, and the same for Weather. Add a found device with `totem integrations add --found <id>`: its address is filled in for you. If adding fails, the error names the setting and what it takes. `totem integrations available <name>` lists what one integration needs. Give a password with `--secret-env password=VARIABLE` or `--secret-stdin password`, or leave it out to be asked. For Philips Hue or Lutron Caseta, `totem integrations add hue --set host=<bridge address>` says which button to press, and `totem integrations continue <id>` finishes. The app does the same under **Settings > Integrations**. Integrations added with a **Config file** are set up as the [integrations reference](docs/integrations.md) shows.

**5. Check devices and rooms.**

```sh
totem integrations
totem devices
totem rooms
```

You should see: each integration `Running`, and its devices by room. A device that has not reported yet shows `No data`. If not: the `Detail` column says what is wrong; see [Troubleshooting](docs/troubleshooting.md).

**6. Control something, then make a routine and a scene.** Without hardware, use two switches that live in the hub and a routine that turns on Porch light when Guest mode turns on:

```sh
sed -i.bak '/^definitions = \[\]$/d' ~/.config/totem/totem.toml
cat >> ~/.config/totem/totem.toml <<'EOF'

[helpers]
enabled = true
input_booleans = [{ path = "/helpers/guest-mode", name = "Guest mode" }, { path = "/helpers/porch-light", name = "Porch light" }]

[[flows.definitions]]
id = "porch-light-for-guests"
trigger_route = { filter = { target = { kind = "exact_path", value = "/helpers/guest-mode" }, schema = { kind = "exact", value = "switch@1" } }, delivery = { class = "latest", capacity = 16 } }
filter_predicates = [{ op = "field_equals", pointer = "/on", value = true }]
emit_actions = [{ kind = "emit_request", target_path = "/helpers/porch-light", schema = "switch@1", payload_override = { on = true } }]
EOF
totemd check
pkill -x totemd; sleep 2; nohup totemd >> ~/totemd.log 2>&1 &
sleep 5
totem on guest mode
totem scenes save Porch on
totem off porch light
totem scenes activate porch on
totem devices
```

You should see: `Guest Mode is on`, then `Activated Porch on`, and `totem devices` shows both switches `On`. If not: `totemd check` names the line to fix. With real devices, use the names `totem devices` shows, and make routines in the app under **Routines**; see [Routines and scenes](docs/routines-and-scenes.md).

**7. Pair Apple Home.** Its bridge listens on port 51826 on the home network.

```sh
totem integrations add homekit
totem integrations apple-home
```

You should see: an eight-digit code and a QR code. The person opens the Home app, taps **Add Accessory** and scans it. Afterwards, `totem integrations apple-home` says `This hub is already added to Apple Home.`

**8. Leave locks, garage doors and the alarm to the person.** A change to them from a routine, a family member or an assistant waits for approval.

```sh
totem approvals
```

You should see: `Nothing is waiting for approval.`, or the waiting changes. The person allows or denies each in the app, or with `totem approvals allow <id>` in their own terminal.

**9. Make a backup.** The person types a passphrase to keep, then presses Enter and Ctrl+D.

```sh
totemd backup create --passphrase-stdin --output ~/totem-backups/home.totembak
```

You should see: `Backup saved to` and the backup's path, then what it contains. If not: see [Backup and restore](docs/backup-and-restore.md).

**10. Start the hub at boot.** On Linux, [install it as a service](docs/install-systemd.md). With Docker, [run it in a container](docs/install-docker.md). On a Mac, keep a terminal running `totemd`.

## Rules while setting up

- The hub listens on this computer only (`127.0.0.1:8787`). Open it to the home network only when the person asks.
- Never open the hub to the internet. For access from away, see [Remote access](docs/remote-access.md).
- The access token controls the home. Never paste it into a chat, ticket, issue or log.
- An assistant never approves a change on the person's behalf.
- Passwords and keys go in through the prompt, `--secret-env`, `--secret-stdin` or `totemd vault`, never through `--set` or the configuration file.

## Done when

- [ ] `totem status` shows `Status        Running` and no `Problem` line.
- [ ] `totem integrations` shows every integration you added as `Running`.
- [ ] `totem devices` lists the devices, each in its room.
- [ ] `totem routines` and `totem scenes` list the routine and the scene.
- [ ] `totem integrations apple-home` says `This hub is already added to Apple Home.`
- [ ] `totemd backup list --dir ~/totem-backups` lists the backup.
- [ ] `totemd check` shows `Hub        http://127.0.0.1:8787`, unless the person chose otherwise.

## Popular integrations

The most used first, by public counts of installed home hubs. Sunrise and sunset and Weather are left out: every home adds them in step 4.

| Integration | What it connects | How it is added | You need |
| --- | --- | --- | --- |
| Google Cast | Google Cast speakers and screens | Form | Each device's address |
| MQTT | Devices that report through an MQTT broker | Form | The broker's address, user name and password |
| Matter | Matter devices through a Matter server | Form | A Matter server with the devices commissioned |
| Tuya | Tuya plugs, switches and lights on your network | Form | Each device's address, ID and local key |
| ESPHome | A device running ESPHome | Form | Its address and encryption key |
| Shelly | Shelly switches, plugs and meters | Form | Each device's address, and its password if set |
| Zigbee | Zigbee devices through Zigbee2MQTT | Form | Zigbee2MQTT and its MQTT broker |
| Smart TVs | LG, Samsung, Sony and Roku TVs | Form | Each TV's address and brand |
| Apple Home | This hub's devices in the Home app | Form | An iPhone, iPad or Mac on the same network |
| Sonos | Sonos speakers | Form | Each speaker's address and `RINCON_` ID |
| Apple TV | Apple TV | Form | Each device's address |
| Philips Hue | Lights and sensors on a Hue bridge | Button press | The bridge's address |
| HomeKit accessories | A HomeKit accessory on your network | Form | Its address, port and 8-digit code |
| TP-Link Kasa and Tapo | TP-Link plugs, power strips, switches and bulbs | Form | Each device's address; for Tapo, the TP-Link account |
| Z-Wave | Z-Wave devices through a Z-Wave JS server | Form | Z-Wave JS server and its address |

All 51 integrations, with what each needs and an example, are in the [integrations reference](docs/integrations.md).

## Status

Totem is at version 0.1.0, built from source; there are no packaged releases yet. Philips Hue, Lutron Caseta, Insteon, Genie Aladdin Connect, Home Assistant import, weather, and sunrise and sunset have run in a real home on real equipment. Every other integration has been tested only against simulated devices built from the maker's published protocol; please report problems with real hardware.

## How it is built and documented

`totemd` is the hub, written in Rust. `totem`, `totem-mcp` and the app are clients of its HTTP API ([docs/openapi/v1.json](docs/openapi/v1.json)). A small core checks every request against the sender's access before it reaches a device. Each integration runs on its own and may contact only the addresses it was given. Devices, rooms and routines are kept in SQLite, passwords in an encrypted vault. The principles are in [PRINCIPLES.md](PRINCIPLES.md), the rules for changes in [RULES.md](RULES.md), and the changes in [CHANGELOG.md](CHANGELOG.md). [The user guide](docs/README.md) covers every topic, including [the command line](docs/cli.md), [adding devices](docs/adding-devices.md), [routines and scenes](docs/routines-and-scenes.md), [security](docs/security.md) and [troubleshooting](docs/troubleshooting.md).

## License

Totem is available under either the [MIT license](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option. Report security problems as described in [SECURITY.md](SECURITY.md).
