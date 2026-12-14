[![ci](https://github.com/anomalyco/wrath/actions/workflows/ci.yml/badge.svg?branch=dev)](https://github.com/anomalyco/wrath/actions/workflows/ci.yml) [![License: MIT or Apache 2.0](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-blue.svg)](#license)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/home-dark.png">
  <img src="docs/images/home-light.png" alt="The Wrath app showing rooms in the sidebar, an approval banner at the top asking whether an assistant may unlock the front lock, and room cards with controls for fans, blinds, lights, sprinklers, the thermostat, the alarm and sensors.">
</picture>

One place to run and automate your smart home. A single local Rust hub (`wrathd`), a web and macOS app, a CLI (`wrath`), local routines and scenes, an Apple Home Bridge, and an MCP server (`wrath-mcp`) with MCP events.

> **Experimental.** Wrath is early software (0.1.0). Philips Hue, Lutron Caseta, Insteon, Home Assistant, Weather, and Sunrise and sunset have run on real hardware; the rest are protocol-tested. Open an issue if something misbehaves with your gear.

---

`wrathd` talks to your devices directly over your home network and serves the app on `127.0.0.1:8787`. Control lights, locks, climate, sensors and media from a browser, `Wrath.app`, a terminal, Apple Home or an AI assistant. Write automations as plain sentences, save scenes, and hold sensitive changes (locks, garage doors, covers, valves and the alarm) for your approval before anything moves.

## Install

Install on macOS or Linux into `~/.wrath` (installs `wrathd`, `wrath`, `wrath-mcp`, and the web app, and adds `~/.wrath/bin` to your `PATH`):

```sh
curl -fsSL https://raw.githubusercontent.com/anomalyco/wrath/dev/install | bash
```

On Apple Silicon Macs, pass `--app` to also install signed `Wrath.app` (`curl -fsSL https://raw.githubusercontent.com/anomalyco/wrath/dev/install | bash -s -- --app`). Pass `--channel stable|beta|dev` to choose a release channel (defaults to `dev` while experimental), or remove the installation anytime with `rm -rf ~/.wrath`.

Or run the container image from GitHub Container Registry:

```sh
docker run -d --name wrath --restart unless-stopped -p 127.0.0.1:8787:8787 -v wrath-data:/var/lib/wrath ghcr.io/anomalyco/wrath
```

See [docs/install-docker.md](docs/install-docker.md) for Compose, host networking (needed for device discovery and Apple Home on Linux), and custom configuration.

Or paste this into your coding agent: *"Install Wrath with `curl -fsSL https://raw.githubusercontent.com/anomalyco/wrath/dev/install | bash`, start `wrathd`, and add my devices with `wrath`."*

Other install guides: [macOS and Linux install](docs/install.md), [start at login on macOS](docs/start-at-login-mac.md), [Linux systemd service](docs/install-systemd.md), and [the macOS app](docs/app.md#the-macos-app).

### First start

```sh
wrathd          # starts the hub in the foreground (Ctrl-C stops it)
wrathd token    # prints the access token and a one-click sign-in link
wrath status    # checks the hub from this computer
```

On first start, `wrathd` creates `~/.config/wrath/wrath.toml` and `~/.local/share/wrath/` (state database, activity history, encrypted vault, `access-token`, and `vault.key`), listens on `http://127.0.0.1:8787`, and starts local device discovery. Run `wrathd token` in your own terminal and open the sign-in link in your browser. Keep the token out of shared logs and agent chats.

See [docs/first-run.md](docs/first-run.md) for sign-in details and [docs/uninstall.md](docs/uninstall.md) to remove the hub.

## Adding devices

Add, edit, disable or remove integrations from **Settings > Integrations** in the app or with `wrath integrations` from a terminal. Changes apply immediately with no restart:

```sh
wrath integrations found
wrath integrations available
wrath integrations add sun --set latitude=52.37 --set longitude=4.90
wrath integrations add --found <id>
```

No hardware handy? Create a virtual switch with `wrath integrations add helpers --set switches.1.name="Porch light"`, or click **Explore a demo home** on the app's Connect screen.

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

- **Devices and rooms.** Home organizes devices by room with plain-language state and controls. From a terminal, address devices by name or `Room/Name` (`wrath on "porch light"`, `wrath set "ceiling lamp" brightness 40`). See [docs/rooms.md](docs/rooms.md).
- **Routines and scenes.** Create automations as plain sentences in the app or CLI:

  ```sh
  wrath routines add "At sunset, turn on the porch light"
  ```

  Routines parse and run locally on the hub with no cloud service or language model, and **Routines > Test** replays recent home activity without touching real devices. Save and restore device states as scenes with `wrath scenes save "Evening"` and `wrath scenes activate evening`. See [docs/routines-and-scenes.md](docs/routines-and-scenes.md).
- **Apple Home Bridge.** Enable the bridge with `wrath integrations add homekit` (or in **Settings > Integrations**), then run `wrath integrations apple-home` to print the pairing code and QR code for Apple's Home app. See [docs/apple-home.md](docs/apple-home.md).
- **MCP server and events (`wrath-mcp`).** Connect OpenCode, Claude Code, Codex, Cursor, or any MCP client with a scoped `agent` token:

  ```sh
  wrathd access mint --id /principals/assistant --role agent --name "Assistant"
  ```

  `wrath-mcp` exposes your devices, rooms, routines, scenes, approvals, and live MCP events using `WRATH_AGENT_TOKEN`. Assistants can inspect the home and control everyday devices (up to 30 actions per minute), never use the hub's root token, cannot unlock doors or change the alarm, and can never approve a pending request. See [docs/api.md](docs/api.md).

<details><summary>MCP client config for wrath-mcp</summary>

```json
{
  "mcpServers": {
    "wrath": {
      "command": "wrath-mcp",
      "env": {
        "WRATH_AGENT_TOKEN": "<token from wrathd access mint --role agent>"
      }
    }
  }
}
```

</details>

- **Approvals.** Requests to unlock doors, open garage doors, move covers, open valves, or change the alarm from routines, `family` tokens, or Apple Home wait in Home and `wrath approvals` until you allow or deny them. Unanswered requests expire.
- **Backups.** Create an encrypted archive while the hub is running:

  ```sh
  wrathd backup create --passphrase-stdin --output ~/wrath-backups/home.wrathbak
  ```

  Verify archives with `wrathd backup verify --passphrase-stdin --archive <file>`. See [docs/backup-and-restore.md](docs/backup-and-restore.md).

### Commands

| Command | What it does |
| --- | --- |
| `wrath status` | Hub version, integration health and anything needing attention |
| `wrath devices [--room <room>]`, `wrath rooms` | Devices with their state, and rooms with device counts |
| `wrath rooms add`, `rename`, `remove`; `wrath devices move`, `rename` | Manage rooms and device names ([docs/rooms.md](docs/rooms.md)) |
| `wrath on`, `off`, `toggle <device>` | Switch a device on, off or toggle it |
| `wrath set <device> <setting> <value>` | Set brightness, temperature, position, volume, speed or color-temp |
| `wrath lock`, `unlock`, `open`, `close <device>` | Locks, garage doors, shades, blinds and valves |
| `wrath arm home\|away\|night`, `wrath disarm` | Arm or disarm the alarm |
| `wrath routines`, `add`, `run`, `on`, `off`, `remove` | Manage and run routines |
| `wrath scenes`, `save`, `activate`, `rename` | List, save, activate or rename scenes |
| `wrath approvals`, `allow <id>`, `deny <id>` | Review pending approval requests |
| `wrath integrations`, `found`, `available`, `add`, `continue`, `change`, `off`, `on`, `remove`, `apple-home` | Manage integrations and show the Apple Home pairing code |
| `wrath watch [--room <room>]` | Stream live events from your home |

Add `--json` to any `wrath` command for machine-readable output. On another computer, pass `--url` and `--token` (or set `WRATH_URL` and `WRATH_TOKEN`).

<details><summary>Hub administration (wrathd) and exit codes</summary>

| Command | What it does |
| --- | --- |
| `wrathd` / `wrathd run` | Start the hub |
| `wrathd init --output <path>` | Write a starter configuration without starting the hub |
| `wrathd check` | Validate config, print resolved paths, and list integrations that will start |
| `wrathd token` | Print the hub's access token and a one-click sign-in link |
| `wrathd homekit` | Print the Apple Home pairing code and QR code |
| `wrathd backup create\|list\|verify\|restore` | Manage encrypted backups |
| `wrathd vault seal-secret\|list` | Store or list device secrets in the encrypted vault |
| `wrathd access mint\|list\|revoke` | Create, list or revoke tokens for family members, guests and assistants |

`wrath` exit codes: `0` done, `1` failed, `2` usage or ambiguous name, `3` cannot reach the hub, `4` not signed in or not allowed, `5` not found. Full reference in [docs/cli.md](docs/cli.md).

</details>

## Security

- **Local by default.** `wrathd` binds `127.0.0.1:8787`, opens no router ports, and uses no cloud relay. To reach it from your LAN, set `bind_addr = "0.0.0.0:8787"` under `[daemon]`. For remote access, put it behind a VPN or HTTPS reverse proxy ([docs/remote-access.md](docs/remote-access.md)).
- **Scoped access and approvals.** Mint separate tokens for `family`, `guest`, `agent`, or `admin` roles with `wrathd access mint`. Sensitive actions from routines, family members, or Apple Home require approval; `guest` and `agent` tokens cannot perform or approve them.
- **Host and network boundaries.** The hub refuses unknown `Host` headers (add custom LAN or proxy names to `allowed_hosts`), isolates each integration to its configured addresses, and stores device credentials in an encrypted vault (`vault.bin`).

Full details in [docs/security.md](docs/security.md).

## Troubleshooting

- **Check health and config:** `wrath status`, `wrath integrations`, and `wrathd check`.
- **Logs:** terminal stdout when run directly, `~/Library/Logs/wrath/wrathd.log` on macOS login agent, `journalctl -u wrath -f` on systemd, or `docker compose logs -f wrath` in Docker. Set `log_level = "debug"` under `[daemon]` for verbose output.
- **Web app not installed:** run `wrathd check` to see the folder the hub checked, verify `share/wrath/ui` from the release archive is present, or set `ui_dir` under `[daemon]`.
- **Invalid access token:** run `wrathd token` on the hub machine and open the new sign-in link.
- **Cannot reach from a phone or custom hostname:** set `bind_addr = "0.0.0.0:8787"` under `[daemon]`, and add any custom hostname (such as `wrath.home.arpa`) to `allowed_hosts`.
- **Slow web app over plain HTTP (especially Safari):** non-localhost plain HTTP disables WebGPU; Wrath falls back to WebGL2, which needs hardware acceleration enabled (or serve over HTTPS for WebGPU).

See [docs/troubleshooting.md](docs/troubleshooting.md) for full diagnostics and [docs/README.md](docs/README.md) for the complete user guide.

## License

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)). Report security issues privately via [SECURITY.md](SECURITY.md). Release notes are in [CHANGELOG.md](CHANGELOG.md).
