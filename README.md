[![ci](https://github.com/anomalyco/totem/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/anomalyco/totem/actions/workflows/ci.yml) [![License: MIT or Apache 2.0](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-blue.svg)](#license)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/home-dark.png">
  <img src="docs/images/home-light.png" alt="The Totem app showing its built-in demo home: rooms in the sidebar, an approval banner at the top asking whether an assistant may unlock the front lock, and room cards with controls for fans, blinds, lights, sprinklers, the thermostat, the alarm and sensors.">
</picture>

Run your home's lights, locks, climate, sensors and media from one hub on your own computer. A single Rust hub (`totemd`), one app for the web and macOS, a command line (`totem`), an Apple Home bridge and an MCP server (`totem-mcp`).

---

`totemd` talks to your devices over your home network and serves the app on `127.0.0.1:8787`. Add devices from the app or with `totem`, write routines as a plain sentence, save scenes, and control your home from a browser, `Totem.app`, a terminal, Apple Home or an AI assistant. When a routine, a family member or an assistant asks to unlock a door, move a garage door or change the alarm, the hub holds the request until you allow it.

## Install

There are no packaged releases yet, so you build from source. You need a Mac or Linux computer with [Rust](https://rustup.rs) (`rustup` installs the pinned toolchain on the first build), `git`, a C compiler, `python3` and about 5 GB of free disk space:

```sh
git clone https://github.com/anomalyco/totem.git && cd totem
cargo install --locked --path crates/totem-daemon
cargo install --locked --path crates/totem-cli
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.130
apps/totem-ui/web/build.sh "${CARGO_HOME:-$HOME/.cargo}/share/totem/ui"
```

Or paste this into your coding agent: *"Install Totem from https://github.com/anomalyco/totem, start the hub and add my devices with `totem`."* The agent can build the hub, start it, check what the hub discovered on your network and add integrations through `totem`. It stops and asks you for the physical steps: pressing a button on a Philips Hue or Lutron bridge, scanning the Apple Home QR code with your phone, opening the sign-in link in your own terminal and browser, typing a backup passphrase, and approving changes to locks, garage doors or the alarm.

Other ways to install and keep the hub running:

| How | Command or guide | Where files live |
| --- | --- | --- |
| From source (macOS, Linux) | Commands above ([docs/install.md](docs/install.md)) | `totemd` and `totem` in `~/.cargo/bin`, web app in `~/.cargo/share/totem/ui` |
| Start at login (macOS) | `deploy/macos/start-at-login.sh` ([docs/start-at-login-mac.md](docs/start-at-login-mac.md)) | `launchd` agent in `~/Library/LaunchAgents/com.github.anomalyco.totem.plist`, log in `~/Library/Logs/totem/totemd.log` |
| Linux service (systemd) | `sudo deploy/install.sh` ([docs/install-systemd.md](docs/install-systemd.md)) | `/usr/local/bin`, `/usr/local/share/totem/ui`, `/etc/totem/totem.toml`, data in `/var/lib/totem`, runs as user `totem` |
| Docker | `docker compose up -d --build` ([docs/install-docker.md](docs/install-docker.md)) | Built locally (no published image); all hub data in the `totem-data` volume |
| macOS app (`Totem.app`) | `apps/totem-ui/macos/bundle.sh` ([docs/app.md#the-macos-app](docs/app.md#the-macos-app)) | `apps/totem-ui/target/macos/Totem.app` (ad-hoc signed for the Mac that built it; another Mac refuses a copy) |
| MCP server (`totem-mcp`) | `cargo install --locked --path crates/totem-mcp` ([docs/api.md#assistants-over-mcp](docs/api.md#assistants-over-mcp)) | `~/.cargo/bin/totem-mcp` |

### First start

```sh
totemd          # runs in the foreground; Ctrl-C stops it
totemd token    # prints the access token and a one-click sign-in link
totem status    # checks the hub from a terminal on the same computer
```

With no configuration file present, the first start does three steps:

1. **Writes its own configuration and data folder.** It creates `~/.config/totem/totem.toml` (which the hub reads on start and never overwrites) and `~/.local/share/totem/` with the state database (`state.db`), activity history (`recorder.db`), encrypted password vault (`vault.bin`), access token (`access-token`) and vault key (`vault.key`). Both key files are created readable only by you and reused across restarts. Before creating a new file, `totemd` looks for `--config`, `$TOTEM_CONFIG`, `./totem.toml`, `/etc/totem/totem.toml` and `~/.config/totem/totem.toml`, in that order.
2. **Listens on this computer only.** The hub serves the web app and its HTTP API on `http://127.0.0.1:8787` and starts device discovery on your home network.
3. **Leaves signing in to you.** Run `totemd token` in your own terminal and open the `http://127.0.0.1:8787/#token=...` link in a browser on this computer. The app saves the token in that browser, strips it from the address bar and opens your home. Keep `totemd token` out of agent chats and logs: anyone with that token controls the home.

See [docs/first-run.md](docs/first-run.md) for the full output and `Totem.app` sign-in, and [docs/uninstall.md](docs/uninstall.md) to remove the hub later.

## Adding devices

Devices enter the hub through integrations. Add, change, turn off or remove them in the app under **Settings > Integrations**, or from a terminal with `totem integrations`. Both use the same forms, validation and vault, and changes apply immediately with no restart:

```sh
totem integrations found
totem integrations available
totem integrations add sun --set latitude=52.37 --set longitude=4.90
totem integrations add --found <id>
```

- **Discovery and catalog.** `totem integrations found` lists supported devices that announced themselves on your network; `totem integrations add --found <id>` fills in the address for you. `totem integrations available <words>` searches the catalog or shows every setting one integration accepts. For several devices of one kind, number them from 1 (`--set devices.1.host=... --set devices.2.host=...`).
- **Passwords and keys never go on the command line.** `totem` refuses secret fields in `--set` so they never land in shell history. Pass `--secret-env <key>=<VARIABLE>`, pipe a line with `--secret-stdin <key>`, or leave the field out to be prompted without echo. Secrets are stored in the encrypted vault and never shown again.
- **Bridges that need a button press.** Philips Hue and Lutron Caseta pair with a physical press on the bridge. In a terminal, `totem integrations add hue --set host=<bridge address>` tells you which button to press and waits for Enter. From a script or an agent, it prints a pairing ID and exits so you can press the button and finish with `totem integrations continue <id>` (or stop with `totem integrations cancel <id>`).
- **Config-file integrations.** Thirteen integrations need choices a form cannot hold (such as rules, people or a cloud sign-in) and are configured in `totem.toml`, checked with `totemd check` and loaded on restart. [docs/adding-devices.md](docs/adding-devices.md) walks through all three paths.
- **Trying it without hardware.** `totem integrations add helpers --set switches.1.name="Porch light"` creates a virtual switch on the hub so you can try controls, scenes and routines right away. On the app's Connect screen, **Explore a demo home** opens a sample home with no hub running at all.

## Popular integrations

The most used first, by public counts of installed home hubs (Sunrise and sunset and Weather are left out, since most homes add them for routines).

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

All 53 integrations, with what each needs and a working configuration example, are in [docs/integrations.md](docs/integrations.md).

## Status

Totem is at version 0.1.0. These integrations have run in a real home on real equipment: Philips Hue, Lutron Caseta, Insteon, Genie Aladdin Connect, Home Assistant import, weather, and sunrise and sunset. Every other integration has been tested only against simulated devices built from the maker's published protocol; please open an issue if something misbehaves with real hardware. Release notes are in [CHANGELOG.md](CHANGELOG.md).

## Using it

- **Devices and rooms.** Home lists every device by room with its state in words ("On, 60%", "Locked", "No data") and controls for switches, dimmers, color temperature, thermostats, blinds, locks and alarms. In a terminal, name a device by its name or as `Room/Name` in any case (`totem on "porch light"`, `totem set "ceiling lamp" brightness 40`); if a short name matches more than one device, `totem` lists the matches and changes nothing.
- **Routines written as a sentence.** Open **Routines > New routine** and type what you want into **Fill in**, or add one from the terminal:

  ```sh
  totem routines add "At sunset, turn on the porch light"
  ```

  Totem reads the sentence locally against your actual devices, prints the **When**, **Only if** and **Then** steps it understood, and asks before saving (`--yes` skips confirmation). No cloud service or language model is involved. When it cannot place a word or cannot run what you asked, it says why in one sentence and saves nothing. Routines run on the hub even when the app is closed, and **Routines > Test** replays recent home activity through a routine without touching real devices. See [docs/routines-and-scenes.md](docs/routines-and-scenes.md).
- **Scenes.** Save how your devices are set right now with **Routines > Scenes > New scene** or `totem scenes save "Evening"`, and restore it with `totem scenes activate evening`. Renaming a scene (`totem scenes rename`) keeps routines pointing at it.
- **Apple Home.** Turn the bridge on with `totem integrations add homekit` (or in **Settings > Integrations**), then run `totem integrations apple-home` to print the eight-digit pairing code and a QR code to scan in Apple's Home app. The bridge listens on TCP port 51826 on your home network and offers every device it knows how to show by default. See [docs/apple-home.md](docs/apple-home.md).
- **Approvals for locks, garage doors and the alarm.** When a routine, a family member's token or an assistant asks to unlock a door, move a garage door or change the alarm, the hub holds the request and shows who asked and why at the top of Home and in `totem approvals`. Nothing happens until you select **Allow** or **Deny** in the app or run `totem approvals allow <id>` in your own terminal. Unanswered requests expire.
- **Backups.** Create one encrypted archive while the hub is running:

  ```sh
  totemd backup create --passphrase-stdin --output ~/totem-backups/home.totembak
  ```

  Type a passphrase of at least 12 characters, press Enter and Ctrl-D. The archive includes your configuration, app-added integrations, devices, rooms, routines, access tokens, vault, key files and Apple Home pairing (activity history is excluded). Check archives with `totemd backup verify --passphrase-stdin --archive <file>` and list them with `totemd backup list --dir ~/totem-backups`. Keep the passphrase and a copy of the archive off the hub's disk; see [docs/backup-and-restore.md](docs/backup-and-restore.md).
- **Command line and agents (`totem-mcp`).** On the hub's machine, `totem` finds the hub's address and access token automatically; from another computer, pass `--url` and `--token` (or set `TOTEM_URL` and `TOTEM_TOKEN`). Add `--json` to any `totem` command for machine-readable output, errors included. For MCP clients (OpenCode, Claude Code, Codex, Cursor and others), install `totem-mcp` and mint an `agent` token for the assistant:

  ```sh
  totemd access mint --id /principals/assistant --role agent --name "Assistant"
  ```

  Pass that token in `TOTEM_AGENT_TOKEN` (or `--token`). `totem-mcp` never uses the hub's own access token: an `agent` token can inspect devices, rooms, routines, scenes and pending approvals and control everyday devices (at most 30 actions a minute), cannot unlock doors, open the garage, move covers or change the alarm, and can never approve a waiting request. See [docs/api.md](docs/api.md).

<details><summary>MCP client entry for totem-mcp</summary>

```json
{
  "mcpServers": {
    "totem": {
      "command": "totem-mcp",
      "env": {
        "TOTEM_AGENT_TOKEN": "<token from totemd access mint --role agent>"
      }
    }
  }
}
```

</details>

### Commands

| Command | What it does |
| --- | --- |
| `totem status` | Hub version, integration health and anything needing attention |
| `totem devices [--room <room>]`, `totem rooms` | Devices with their state, and rooms with device counts |
| `totem rooms add`, `rename`, `remove`; `totem devices move`, `rename` | Make rooms, move devices into them and name devices your way ([docs/rooms.md](docs/rooms.md)) |
| `totem on`, `off`, `toggle <device>` | Switch a device on, off or toggle it |
| `totem set <device> <setting> <value>` | Set brightness, temperature, position, volume, speed or color-temp |
| `totem lock`, `unlock`, `open`, `close <device>` | Locks, garage doors, shades, blinds and valves |
| `totem arm home\|away\|night`, `totem disarm` | Arm or disarm the alarm |
| `totem routines`, `add`, `run`, `on`, `off`, `remove` | List, create from a sentence, run now (`--check-conditions`), toggle or delete routines |
| `totem scenes`, `save`, `activate`, `rename` | List, save current device states, activate or rename scenes |
| `totem approvals`, `allow <id>`, `deny <id>` | List, allow or deny changes waiting for approval |
| `totem integrations`, `found`, `available`, `add`, `continue`, `change`, `off`, `on`, `remove`, `apple-home` | Manage integrations and show the Apple Home pairing code |
| `totem watch [--room <room>]` | Stream live events from your home (`Ctrl-C` stops it) |

<details><summary>Hub administration commands (totemd) and CLI exit codes</summary>

| Command | What it does |
| --- | --- |
| `totemd` / `totemd run` | Start the hub |
| `totemd init --output <path>` | Write a starter configuration without starting the hub |
| `totemd check` | Validate the configuration, show resolved paths and list integrations that will start |
| `totemd token` | Print the hub's access token and a one-click sign-in link |
| `totemd homekit` | Print the Apple Home pairing code and QR code |
| `totemd backup create\|list\|verify\|restore` | Manage encrypted backups |
| `totemd vault seal-secret\|list` | Store or list device secrets in the encrypted vault |
| `totemd access mint\|list\|revoke` | Create, list or revoke tokens for family members, guests and assistants |

`totem` exit codes: `0` done, `1` failed, `2` usage or ambiguous name, `3` cannot reach the hub, `4` not signed in or not allowed, `5` not found. Full reference in [docs/cli.md](docs/cli.md).

</details>

## How it works

`totemd` is one Rust binary containing the hub core, the integrations and the HTTP API ([docs/openapi/v1.json](docs/openapi/v1.json)). The web app, `Totem.app`, `totem` and `totem-mcp` are all clients of that same API (with live updates over server-sent events), so every interface goes through the same access and approval checks.

A small core checks each request against the caller's role before it reaches a device. Each integration runs on its own: when a device stops answering, the integration marks itself retrying and backs off from 5 seconds up to 5 minutes without stopping the hub or other integrations. Devices, routines and scenes are stored in SQLite (`state.db`), your rooms and device names in `config/rooms.toml`, 30 days of activity history in `recorder.db`, and device passwords in an encrypted vault (`vault.bin`).

## Security

- **This computer only by default.** The hub binds `127.0.0.1:8787`, opens no ports on your router and connects to no outside relay. To reach the app from other devices on a home network you trust, set `bind_addr = "0.0.0.0:8787"` under `[daemon]` in `totem.toml`. Because the hub speaks plain HTTP, never expose port 8787 directly to the internet; use a VPN into your home network or your own HTTPS reverse proxy for access away from home ([docs/remote-access.md](docs/remote-access.md)).
- **Access tokens and roles.** On first start the hub writes `<data_dir>/access-token`, readable only by the hub's user; anyone who has it has full control. To rotate a leaked token, delete `access-token` and restart the hub. Give other people and apps their own tokens with `totemd access mint` using the `family`, `guest`, `agent` or `admin` role, and revoke them anytime with `totemd access revoke`.
- **Approvals.** Actions on locks, garage doors, covers and the alarm from routines or `family` tokens wait for your approval. `guest` and `agent` tokens cannot perform those actions at all, and no assistant can approve a request.
- **Per-integration address limits.** Each integration may contact only the addresses in its `allowed_cidrs` or `allowed_hosts`. Device integrations accept only private home-network addresses, and a password saved for one integration is given only to that integration.
- **Encrypted vault.** Device passwords and keys live in `vault.bin` and are refused if written directly in `totem.toml`. By default `vault.key` in the data folder unlocks the vault; to keep the key off disk, set `passphrase = "${TOTEM_VAULT_PASSPHRASE}"` under `[vault]` before the first start.

Details on ports, roles, vault options and systemd sandboxing are in [docs/security.md](docs/security.md).

## Troubleshooting

- `totem status` shows the hub, integration summary and any `Problem` line; `totem integrations` shows each integration's state (`Running`, `Retrying`, `Not working`, `Stopped`) and the reason.
- `totemd check` prints the configuration file, data folder, token path, web app folder and every integration that will start. A bad setting names the section, key and fix and exits with code 2.
- Logs: in a terminal, `totemd` writes straight to the terminal; with macOS start-at-login, `tail -f ~/Library/Logs/totem/totemd.log`; with systemd, `journalctl -u totem -f`; with Docker, `docker compose logs -f totem`. Set `log_level = "debug"` under `[daemon]` for more detail.
- Browser says "The web app is not installed": `totemd check` shows the folder the hub looked in. Re-run `apps/totem-ui/web/build.sh "${CARGO_HOME:-$HOME/.cargo}/share/totem/ui"` or set `ui_dir` under `[daemon]`.
- App says the access token is not valid: run `totemd token` on the hub's machine and open the new sign-in link (this happens after deleting `access-token` or restoring a different data folder).
- Phone or another computer cannot reach the hub: set `bind_addr = "0.0.0.0:8787"` under `[daemon]` and restart (in Docker, publish `"8787:8787"`).
- An integration keeps retrying: the hub stays up and retries on its own up to every 5 minutes. Check `Detail` in `totem integrations` or **Settings > Integrations**, and give devices fixed addresses in your router.

More in [docs/troubleshooting.md](docs/troubleshooting.md) and the full user guide in [docs/README.md](docs/README.md).

## Development

The hub crates and the app (`apps/totem-ui`) are separate Cargo workspaces, both pinned to the Rust toolchain in `rust-toolchain.toml`:

```sh
cargo test --workspace --locked
cargo test --manifest-path apps/totem-ui/Cargo.toml --locked
```

`apps/totem-ui/web/build.sh` builds the static web bundle; `apps/totem-ui/macos/bundle.sh` builds `Totem.app`. For raw API inspection, events and integration packaging tools, run `totem dev --help`.

## License

Totem is available under either the [MIT license](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option. Report security problems privately as described in [SECURITY.md](SECURITY.md).
