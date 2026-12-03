[![ci](https://github.com/anomalyco/totem/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/anomalyco/totem/actions/workflows/ci.yml)

# Totem

Totem is a home hub you run on your own computer. It connects the lights, locks, sensors and
other devices in your home, and you control them from an app on your Mac or in a web browser.

![The Totem app showing the demo home](docs/images/home-light.png)

*The app showing the demo home, a set of sample devices you can explore without any hardware.*

## What works today

- **The hub** (`totemd`) starts with no setup: it writes its own configuration, creates an
  access token and a vault key, and serves the app on `http://127.0.0.1:8787`. It listens on
  your computer only until you choose otherwise.
- **The app** runs in a web browser (served by the hub) and as a macOS app. It shows your
  rooms and devices, activity, routines and scenes, and the hub's integrations.
- **Integrations.** The hub has 52 built-in integrations, listed in
  [docs/integrations.md](docs/integrations.md). Two have been run against real equipment in a
  home: **Home Assistant** and **Lutron Caseta**. Every other integration, including Philips
  Hue, Insteon, Z-Wave, Zigbee, Matter and Genie Aladdin Connect, has only been tested against
  simulated devices built from each maker's published protocol. Expect rough edges with real
  hardware, and please report them.
- **You add devices in a configuration file** today. Adding integrations from the app is
  being built and is not in this version.
- **Also in the hub:** encrypted backups, an Apple Home bridge, routines and scenes, and
  access tokens for family members that need your approval before they unlock a door, move a
  garage door or change the alarm.

## Install and first run

You need [Rust](https://rustup.rs) and `git`. On macOS or Linux:

```sh
git clone https://github.com/anomalyco/totem.git && cd totem
cargo install --locked --path crates/totem-daemon
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.130
apps/totem-ui/web/build.sh "${CARGO_HOME:-$HOME/.cargo}/share/totem/ui"
totemd
```

The first build takes a while. When the hub says `Totem 0.1.0 is running`, open a second
terminal and run:

```sh
totemd token
```

Open the sign-in link it prints. The app opens in your browser, already signed in. Your home is
empty until you add devices.

Prefer a container or a service that starts at boot? See
[Install with Docker](docs/install-docker.md) and [Install as a service](docs/install-systemd.md).

## Where to go next

- [First run and signing in](docs/first-run.md)
- [Add your first devices](docs/adding-devices.md)
- [The user guide](docs/README.md): every topic, from backups to troubleshooting
- [Security in plain words](docs/security.md)

## Design and research

How Totem is built, and why: [PRINCIPLES.md](PRINCIPLES.md) for the founding principles,
[RULES.md](RULES.md) for how features are added, and [research/](research/) for the
architecture studies and topic notes behind it. Contributors start with
[docs/contributing/](docs/contributing/) and [AGENTS.md](AGENTS.md).

## License

Totem is available under either the [MIT license](LICENSE-MIT) or the
[Apache License 2.0](LICENSE-APACHE), at your option. Report security problems as described in
[SECURITY.md](SECURITY.md).
