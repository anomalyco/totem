[![ci](https://github.com/anomalyco/totem/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/anomalyco/totem/actions/workflows/ci.yml) [![License: MIT or Apache 2.0](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-blue.svg)](#license)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/home-dark.png">
  <img src="docs/images/home-light.png" alt="The Totem app showing rooms in the sidebar, an approval banner at the top asking whether an assistant may unlock the front lock, and room cards with controls for fans, blinds, lights, sprinklers, the thermostat, the alarm and sensors.">
</picture>

One place to run and automate your smart home. A single local Rust hub (`totemd`), a web and macOS app, a CLI (`totem`), local routines and scenes, an Apple Home Bridge, and an MCP server (`totem-mcp`) with MCP events.

> **Experimental.** Totem is early software (0.1.0). Philips Hue, Lutron Caseta, Insteon, Home Assistant, Weather, and Sunrise and sunset have run on real hardware; the rest are protocol-tested. Open an issue if something misbehaves with your gear.

---

`totemd` talks to your devices directly over your home network and serves the app on `127.0.0.1:8787`. Control lights, locks, climate, sensors and media from a browser, `Totem.app`, a terminal, Apple Home or an AI assistant. Write automations as plain sentences, save scenes, and hold sensitive changes (locks, garage doors, covers, valves and the alarm) for your approval before anything moves.

## Install

Install on macOS or Linux into `~/.totem` (installs `totemd`, `totem`, `totem-mcp`, and the web app, and adds `~/.totem/bin` to your `PATH`):

```sh
curl -fsSL https://raw.githubusercontent.com/anomalyco/totem/dev/install | bash
```

On Apple Silicon Macs, pass `--app` to also install signed `Totem.app` (`curl -fsSL https://raw.githubusercontent.com/anomalyco/totem/dev/install | bash -s -- --app`). Pass `--channel stable|beta|dev` to choose a release channel (defaults to `dev` while experimental), or remove the installation anytime with `rm -rf ~/.totem`.

Or run the container image from GitHub Container Registry:

```sh
docker run -d --name totem --restart unless-stopped -p 127.0.0.1:8787:8787 -v totem-data:/var/lib/totem ghcr.io/anomalyco/totem
```

See [docs/install-docker.md](docs/install-docker.md) for Compose, host networking (needed for device discovery and Apple Home on Linux), and custom configuration.

Or paste this into your coding agent: *"Install Totem with `curl -fsSL https://raw.githubusercontent.com/anomalyco/totem/dev/install | bash`, start `totemd`, and add my devices with `totem`."*

Other install guides: [macOS and Linux install](docs/install.md), [start at login on macOS](docs/start-at-login-mac.md), [Linux systemd service](docs/install-systemd.md), and [the macOS app](docs/app.md#the-macos-app).

### First start

```sh
totemd          # starts the hub in the foreground (Ctrl-C stops it)
totemd token    # prints the access token and a one-click sign-in link
totem status    # checks the hub from this computer
```

On first start, `totemd` creates `~/.config/totem/totem.toml` and `~/.local/share/totem/` (state database, activity history, encrypted vault, `access-token`, and `vault.key`), listens on `http://127.0.0.1:8787`, and starts local device discovery. Run `totemd token` in your own terminal and open the sign-in link in your browser. Keep the token out of shared logs and agent chats.

See [docs/first-run.md](docs/first-run.md) for sign-in details and [docs/uninstall.md](docs/uninstall.md) to remove the hub.

## Adding devices

Add, edit, disable or remove integrations from **Settings > Integrations** in the app or with `totem integrations` from a terminal. Changes apply immediately with no restart:

```sh
totem integrations found
totem integrations available
totem integrations add sun --set latitude=52.37 --set longitude=4.90
totem integrations add --found <id>
```

No hardware handy? Create a virtual switch with `totem integrations add helpers --set switches.1.name="Porch light"`, or click **Explore a demo home** on the app's Connect screen.

See [docs/adding-devices.md](docs/adding-devices.md) for app, CLI, and config-file setup, and [docs/integrations.md](docs/integrations.md) for every integration.

## Popular integrations

| Integration | What it connects | You need |
| --- | --- | --- |
| Google Cast | Google Cast speakers and screens | Each device's address |
| MQTT | Devices that report through an MQTT broker | The broker's address, user name and password |
| Matter | Matter devices through a Matter server | A Matter server with the devices commissioned |
| Tuya | Tuya plugs, switches and lights on your network | Each device's address, ID and local key |
| ESPHome | A device running ESPHome | Its address and encryption key |
| Shelly | Shelly switches, plugs and meters | Each device's address, and its password if set |
| Zigbee | Zigbee devices through Zigbee2MQTT | Zigbee2MQTT and its MQTT broker |
| Smart TVs | LG, Samsung, Sony, Hisense and Roku TVs | Each TV's address and brand |
| Apple Home | This hub's devices in the Home app | An iPhone, iPad or Mac on the same network |
| Sonos | Sonos speakers | Each speaker's address and `RINCON_` ID |
| Apple TV | Apple TV | Each device's address |
| Philips Hue | Lights and sensors on a Hue bridge | The bridge's address |
| HomeKit accessories | A HomeKit accessory on your network | Its address, port and 8-digit code |
| TP-Link Kasa and Tapo | TP-Link plugs, power strips, switches and bulbs | Each device's address; for Tapo, the TP-Link account |
| Z-Wave | Z-Wave devices through a Z-Wave JS server | Z-Wave JS server and its address |

All 53 integrations, with examples and setup notes, are in [docs/integrations.md](docs/integrations.md).

## Using it

- **Devices and rooms.** Home organizes devices by room with plain-language state and controls. From a terminal, address devices by name or `Room/Name` (`totem on "porch light"`, `totem set "ceiling lamp" brightness 40`). See [docs/rooms.md](docs/rooms.md).
- **Routines and scenes.** Create automations as plain sentences in the app or CLI:

  ```sh
  totem routines add "At sunset, turn on the porch light"
  ```

  Routines parse and run locally on the hub with no cloud service or language model, and **Routines > Test** replays recent home activity without touching real devices. Save and restore device states as scenes with `totem scenes save "Evening"` and `totem scenes activate evening`. See [docs/routines-and-scenes.md](docs/routines-and-scenes.md).
- **Apple Home Bridge.** Enable the bridge with `totem integrations add homekit` (or in **Settings > Integrations**), then run `totem integrations apple-home` to print the pairing code and QR code for Apple's Home app. See [docs/apple-home.md](docs/apple-home.md).
- **MCP server and events (`totem-mcp`).** Connect OpenCode, Claude Code, Codex, Cursor, or any MCP client with a scoped `agent` token:

  ```sh
  totemd access mint --id /principals/assistant --role agent --name "Assistant"
  ```

  `totem-mcp` exposes your devices, rooms, routines, scenes, approvals, and live MCP events using `TOTEM_AGENT_TOKEN`. Assistants can inspect the home and control everyday devices (up to 30 actions per minute), never use the hub's root token, cannot unlock doors or change the alarm, and can never approve a pending request. See [docs/api.md](docs/api.md).

<details><summary>MCP client config for totem-mcp</summary>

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

- **Approvals.** Requests to unlock doors, open garage doors, move covers, open valves, or change the alarm from routines, `family` tokens, or Apple Home wait in Home and `totem approvals` until you allow or deny them. Unanswered requests expire.
- **Backups.** Create an encrypted archive while the hub is running:

  ```sh
  totemd backup create --passphrase-stdin --output ~/totem-backups/home.totembak
  ```

  Verify archives with `totemd backup verify --passphrase-stdin --archive <file>`. See [docs/backup-and-restore.md](docs/backup-and-restore.md).

### Commands

| Command | What it does |
| --- | --- |
| `totem status` | Hub version, integration health and anything needing attention |
| `totem devices [--room <room>]`, `totem rooms` | Devices with their state, and rooms with device counts |
| `totem rooms add`, `rename`, `remove`; `totem devices move`, `rename` | Manage rooms and device names ([docs/rooms.md](docs/rooms.md)) |
| `totem on`, `off`, `toggle <device>` | Switch a device on, off or toggle it |
| `totem set <device> <setting> <value>` | Set brightness, temperature, position, volume, speed or color-temp |
| `totem lock`, `unlock`, `open`, `close <device>` | Locks, garage doors, shades, blinds and valves |
| `totem arm home\|away\|night`, `totem disarm` | Arm or disarm the alarm |
| `totem routines`, `add`, `run`, `on`, `off`, `remove` | Manage and run routines |
| `totem scenes`, `save`, `activate`, `rename` | List, save, activate or rename scenes |
| `totem approvals`, `allow <id>`, `deny <id>` | Review pending approval requests |
| `totem integrations`, `found`, `available`, `add`, `continue`, `change`, `off`, `on`, `remove`, `apple-home` | Manage integrations and show the Apple Home pairing code |
| `totem watch [--room <room>]` | Stream live events from your home |

Add `--json` to any `totem` command for machine-readable output. On another computer, pass `--url` and `--token` (or set `TOTEM_URL` and `TOTEM_TOKEN`).

<details><summary>Hub administration (totemd) and exit codes</summary>

| Command | What it does |
| --- | --- |
| `totemd` / `totemd run` | Start the hub |
| `totemd init --output <path>` | Write a starter configuration without starting the hub |
| `totemd check` | Validate config, print resolved paths, and list integrations that will start |
| `totemd token` | Print the hub's access token and a one-click sign-in link |
| `totemd homekit` | Print the Apple Home pairing code and QR code |
| `totemd backup create\|list\|verify\|restore` | Manage encrypted backups |
| `totemd vault seal-secret\|list` | Store or list device secrets in the encrypted vault |
| `totemd access mint\|list\|revoke` | Create, list or revoke tokens for family members, guests and assistants |

`totem` exit codes: `0` done, `1` failed, `2` usage or ambiguous name, `3` cannot reach the hub, `4` not signed in or not allowed, `5` not found. Full reference in [docs/cli.md](docs/cli.md).

</details>

## Security

- **Local by default.** `totemd` binds `127.0.0.1:8787`, opens no router ports, and uses no cloud relay. To reach it from your LAN, set `bind_addr = "0.0.0.0:8787"` under `[daemon]`. For remote access, put it behind a VPN or HTTPS reverse proxy ([docs/remote-access.md](docs/remote-access.md)).
- **Scoped access and approvals.** Mint separate tokens for `family`, `guest`, `agent`, or `admin` roles with `totemd access mint`. Sensitive actions from routines, family members, or Apple Home require approval; `guest` and `agent` tokens cannot perform or approve them.
- **Host and network boundaries.** The hub refuses unknown `Host` headers (add custom LAN or proxy names to `allowed_hosts`), isolates each integration to its configured addresses, and stores device credentials in an encrypted vault (`vault.bin`).

Full details in [docs/security.md](docs/security.md).

## Troubleshooting

- **Check health and config:** `totem status`, `totem integrations`, and `totemd check`.
- **Logs:** terminal stdout when run directly, `~/Library/Logs/totem/totemd.log` on macOS login agent, `journalctl -u totem -f` on systemd, or `docker compose logs -f totem` in Docker. Set `log_level = "debug"` under `[daemon]` for verbose output.
- **Web app not installed:** run `totemd check` to see the folder the hub checked, verify `share/totem/ui` from the release archive is present, or set `ui_dir` under `[daemon]`.
- **Invalid access token:** run `totemd token` on the hub machine and open the new sign-in link.
- **Cannot reach from a phone or custom hostname:** set `bind_addr = "0.0.0.0:8787"` under `[daemon]`, and add any custom hostname (such as `totem.home.arpa`) to `allowed_hosts`.
- **Slow web app over plain HTTP (especially Safari):** non-localhost plain HTTP disables WebGPU; Totem falls back to WebGL2, which needs hardware acceleration enabled (or serve over HTTPS for WebGPU).

See [docs/troubleshooting.md](docs/troubleshooting.md) for full diagnostics and [docs/README.md](docs/README.md) for the complete user guide.

## License

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)). Report security issues privately via [SECURITY.md](SECURITY.md). Release notes are in [CHANGELOG.md](CHANGELOG.md).
