[![ci](https://github.com/anomalyco/totem/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/anomalyco/totem/actions/workflows/ci.yml) [![License: MIT or Apache 2.0](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-blue.svg)](#license)

# Totem

Totem is a self-hosted home hub: it runs on your own computer, connects your lights, locks,
sensors and other devices, and gives you an app, a command line and an API to control them.

![The Totem app showing the demo home](docs/images/home-light.png)

*The app on the demo home, a set of sample devices you can explore without any hardware.*

## Why Totem

- **It runs on your computer and listens only there.** The hub serves the app on
  `127.0.0.1:8787` until you choose to open it to your home network. It opens no port on your
  router and keeps no connection to an outside service of its own.
- **Sensitive actions need a person.** Unlocking a door, moving a garage door or changing the
  alarm waits for your approval when a routine or a family member asks for it. Assistants are
  not allowed those actions at all by default.
- **Integrations are isolated.** Each integration runs on its own and may contact only the
  addresses it was given. One that fails is marked as not working and retried; the hub and the
  other integrations keep running.
- **One API for everything.** The app, the `totem` command line and the agent interface all use
  the same HTTP API, with the same access rules.

## Status

Totem is at version 0.1.0. You build it from source; there are no packaged releases yet.

- **Run in a real home on real equipment:** Insteon (USB modem), Philips Hue, Lutron Caseta,
  Genie Aladdin Connect, Home Assistant (bringing in its devices), weather, and sunrise and
  sunset.
- **Tested only against simulated devices:** every other integration. Each simulator is built
  from the maker's published protocol. Expect rough edges with real hardware, and please report
  them.
- **Known limits:** the camera integration takes one camera (use Frigate for more); cloud
  sign-in integrations such as Google Nest are set up in the configuration file, not the app;
  the macOS app is signed for the Mac that built it and is not notarized.
  [Routines and scenes](docs/routines-and-scenes.md#limits-in-this-version) lists the limits
  of routines.

## Quick start

You need [Rust](https://rustup.rs), `git`, a C compiler and `python3`, on macOS or Linux. See
[Install from source](docs/install.md) for details.

```sh
git clone https://github.com/anomalyco/totem.git && cd totem
cargo install --locked --path crates/totem-daemon
cargo install --locked --path crates/totem-cli
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.130
apps/totem-ui/web/build.sh "${CARGO_HOME:-$HOME/.cargo}/share/totem/ui"
totemd
```

The first build takes several minutes. The hub writes its own configuration, access token and
vault key, then prints `Totem 0.1.0 is running`. In a second terminal:

```sh
totem status
totemd token
```

Open the sign-in link that `totemd token` prints. The app opens in your browser, signed in.
Add your first devices from **Settings > Integrations**.

To run the hub at boot, see [Install with Docker](docs/install-docker.md) or
[Install as a service](docs/install-systemd.md).

## What you can do

| Area | What you get |
| --- | --- |
| Devices and rooms | See every device by room, with its state in words, and control it from the app on the web or macOS. |
| Integrations | Add, change, turn off and remove them from the app, or keep them in the configuration file. |
| Routines and scenes | Triggers on time, sunrise and sunset with offsets, weekdays and device changes; conditions on time, daylight and other devices; actions on devices and scenes. Run any routine now. |
| Apple Home | Show your devices in the Home app on iPhone, iPad and Mac. Add the bridge from the app and scan its pairing code. |
| Activity history | What happened in your home over the last 30 days, searchable by room. |
| Backups | One encrypted file with your configuration, devices, routines and vault. |
| Remote access | Off. The hub has no remote listener; reach it from away through your own VPN or HTTPS proxy. |
| Command line | `totem` for status, devices, routines, scenes, approvals and live activity, with `--json` for scripts. |
| Agents | `totem-mcp` gives an assistant its own access token and only the access you choose. It cannot approve anything. |

## Integrations

51 integrations, by the category the app lists them under. 38 are added from the app: 36 with a
short form, and Philips Hue and Lutron Caseta by pressing a button on the bridge. The other 13
need choices a form cannot hold, such as rules, people or a cloud sign-in, and are set up in the
configuration file.

| Category | Count | Integrations |
| --- | --- | --- |
| Lights | 12 | Philips Hue, Lutron Caseta, Insteon, Shelly, TP-Link Kasa and Tapo, WLED, LIFX, Govee, Tuya, Sonoff, Meross, Adaptive lighting |
| Bridges and hubs | 8 | Home Assistant, Zigbee, Z-Wave, Matter, MQTT, HomeKit accessories, Apple Home, Linked hubs |
| Climate | 2 | Heating and cooling, Google Nest |
| Energy | 5 | Solar and smart meters, EV chargers, Battery backup (UPS), Energy, Power estimates |
| Security | 5 | Alarm panel, Cameras, Frigate cameras, UniFi, Genie Aladdin Connect |
| Sensors | 5 | ESPHome, Bluetooth sensors, Weather, Presence, Room presence |
| Media | 5 | Sonos, Apple TV, Google Cast, Smart TVs, Media players |
| Other | 9 | Sunrise and sunset, Calendar, Notifications, Webhooks and web polling, Schedules, Voice control, Irrigation, Robot vacuums, Bambu Lab printers |

The [integrations reference](docs/integrations.md) says how to add each one, what it needs, and
gives a configuration example for every one.

## How it is built

- Written in Rust. `totemd` is the hub; `totem` and `totem-mcp` are clients of its HTTP API,
  which is described in [docs/openapi/v1.json](docs/openapi/v1.json).
- A small core routes every message between devices and checks each request against the
  sender's access rules before it reaches a device. It has no built-in device types.
- Every integration, built-in or not, uses the same public interface, and any of them can be
  removed. Integrations can also be packaged as WebAssembly and run in a sandbox.
- Devices, rooms and routines are stored in SQLite; passwords and sign-ins in an encrypted vault.
- The app is one Rust codebase that runs natively on macOS and as WebAssembly in the browser.
- The founding principles are in [PRINCIPLES.md](PRINCIPLES.md), the rules for adding features
  in [RULES.md](RULES.md), and the design studies behind them in [research/](research/).

## Documentation

- [The user guide](docs/README.md): every topic in one place.
- [First run and signing in](docs/first-run.md)
- [Add your first devices](docs/adding-devices.md)
- [Routines and scenes](docs/routines-and-scenes.md)
- [The command line](docs/cli.md)
- [Security in plain words](docs/security.md)
- [Troubleshooting](docs/troubleshooting.md)

## Contributing

Start with [PRINCIPLES.md](PRINCIPLES.md), [RULES.md](RULES.md) and
[docs/contributing/](docs/contributing/), which covers writing a new integration. Every
configuration example in the docs is loaded by the hub's real configuration loader in a test, so
documentation changes are checked too. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

Totem is available under either the [MIT license](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option. Report security problems as described in
[SECURITY.md](SECURITY.md).
