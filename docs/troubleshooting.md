# Troubleshooting

## First steps

1. **Validate the configuration:**

   ```sh
   totemd check
   ```

   Prints the active configuration file, data folder, state and vault files, web app folder,
   whether a hub is running, and which integrations will start. Any missing vault secret, invalid
   address, or unknown setting is reported with its section, key, and fix. Exit code `0` means OK;
   exit code `2` means the configuration needs fixing.

2. **Check live status and integrations:**

   ```sh
   totem status
   totem integrations
   ```

   `totem status` summarizes the hub and lists any `Problem` line. `totem integrations` shows each
   integration's state and error detail:

   ```text
   Integration       State     Detail
   Device discovery  Running
   MQTT              Retrying  Could not connect: the device did not answer in time
   ```

   You can also query `curl -s http://127.0.0.1:8787/v1/health` (returns `ok` when every
   integration is healthy, or `degraded` when at least one is failing or retrying; sends `401` if
   you pass an invalid token).

## What the integration states mean

| In the app | In `totem` | What it means |
| --- | --- | --- |
| Starting | Starting | The hub is starting or the integration was just added. |
| Working | Running | Connected, and all devices are answering. |
| Partly working | Running (with detail) | Running, but one or more devices in this integration are not answering. |
| Not working | Retrying / Not working | Cannot start or reach its device. The reason is shown beside it. The hub retries with exponential backoff from 5 seconds up to every 5 minutes. |
| Turned off | Stopped | Turned off by you; settings are kept. |

A failing integration never stops the hub or other integrations.

## Logs

- **Foreground terminal:** written straight to stdout/stderr.
- **macOS login agent:** `tail -f ~/Library/Logs/totem/totemd.log`
- **Linux systemd service:** `journalctl -u totem -f`
- **Docker:** `docker compose logs -f totem`

Set `log_level = "debug"` under `[daemon]` and restart for raw errors and attempt counts, or
`log_format = "json"` for structured logs. Identical log lines are rate-limited to once per
minute.

## Common problems

### The hub will not start

Startup failures print the failing part, the setting, and the fix, and exit with code `1`:

```text
Totem could not start its HTTP listener: port 8787 is already in use by another program
  Setting: [daemon] bind_addr
  Fix: stop the other program (or another hub) using port 8787, or set a different port in [daemon] bind_addr
```

```text
Totem could not start its data folder: another hub is already running with the data folder ~/.local/share/totem
  Setting: [daemon] data_dir
  Fix: stop the other hub first, or give this one its own data_dir
```

### A setting is refused

Configuration problems exit with code `2` and name the exact section, key, and fix:

```text
Problem in totem.toml
  [sun] has a setting named latitud that the hub does not know
  Fix: check the spelling; settings allowed here are enabled, latitude, longitude, clock_glob, emit_on_start
```

```text
Problem in totem.toml
  [mqtt] password uses ${TOTEM_MQTT_PASSWORD}, but that environment variable is not set
  Fix: set TOTEM_MQTT_PASSWORD in the hub's environment, or set enabled = false under [mqtt] to turn it off
```

```text
Problem in totem.toml
  [mqtt] password holds a secret written directly in the file
  Fix: move the value into an environment variable and write ${NAME} here, or save it with `totemd vault seal-secret` and write its secret:// handle here
```

### An integration is not working

The hub keeps running and retries from 5 seconds up to every 5 minutes. Fix the underlying cause
and it recovers on its own. For integrations added in the app, open **Settings > Integrations**
and choose **Change settings** to update an address or credential.

- **`Could not connect: nothing is answering at that address.`** The device is off or the address
  is wrong. Assign the device a fixed IP in your router.
- **`Could not connect: the device did not answer in time.`** Wrong address, device unreachable,
  or a firewall between the hub and the device.
- **`A saved sign-in it needs is missing from the vault.`** Run `totemd check`; it names the
  missing secret and prints the exact `totemd vault seal-secret` command (for per-device secrets,
  the owner is `/adapters/<device name>`). Restart after saving it.
- **`The device refused the saved sign-in.`** The key or password is wrong or was reset on the
  device. Save it again.
- **`Its address is not on your home network, so the hub will not send its saved key there.`**
  Device integrations accept only private LAN addresses (`192.168.x.x`, `10.x.x.x`, or
  `172.16.x.x` to `172.31.x.x`). Update the device address (and `allowed_cidrs` if configured in
  `totem.toml`).
- **`The bridge did not see the button press.`** During Philips Hue or Lutron Caseta pairing, press
  the physical button on the bridge and select **Continue** (or run `totem integrations continue`)
  within the pairing window.

### Some devices of an integration do not answer

When one device of a multi-device integration stops answering, the app shows **Partly working**
with a message such as `1 of 2 devices is not answering`, while the remaining devices keep
working. Check that device's power and IP address.

### The browser shows "The web app is not installed on this hub"

The hub could not find `index.html` in its web app folder. Run `totemd check` to see the path it
checked (`Web app`). Ensure `share/totem/ui` from the release archive is installed next to the
`bin/` folder holding `totemd`, set `ui_dir` under `[daemon]`, or build the web app as described
in [Install](install.md#add-the-web-app).

### The app says the access token is not valid

```text
That access token is not valid. Check it, or sign in again.
```

Run `totemd token` on the hub machine and open the new sign-in link. This happens after
`access-token` was regenerated or a different data folder was restored.

If `access-token` was deleted while the hub is still running, `totemd token` refuses to create a
mismatched file and tells you to restart the hub:

```text
The hub's access token file ~/.local/share/totem/access-token is missing, but the running hub still uses the token it started with, so a new file would not let anyone in. Restart the hub: ...
```

Restart the hub to generate a fresh token (all clients sign in again), or restore the previous
`access-token` file from backup before restarting.

### Vault key missing, changed, or unreadable

If `<data_dir>/vault.key` is deleted, replaced, or unreadable:

- While the hub is running, it flags the vault on the status board (`totem status`) so you can fix
  it before restarting.
- On start (or `totemd check`), the hub refuses to open `vault.bin` with
  `the vault at ... exists but its key file ... is missing` or
  `the vault key in ... is not the key that sealed this vault`.

Restore the original `vault.key` from backup, or set `passphrase` under `[vault]` to the
passphrase that sealed the vault.

### Permission denied on `data_dir` or `access-token`

- **CLI or app cannot read `access-token`:** On a Linux systemd install, `access-token` is owned
  by user `totem` (`0600`). Run `sudo -u totem totemd token --config /etc/totem/totem.toml` to get
  the sign-in link, or mint a dedicated token with `totemd access mint` and pass `--token` /
  `TOTEM_TOKEN`.
- **Hub cannot lock or write `data_dir`:** Ensure the user running `totemd` owns and can write to
  the configured `[daemon] data_dir` and database files.

### The app cannot reach the hub from another device

The hub listens on `127.0.0.1:8787` by default. Set `bind_addr = "0.0.0.0:8787"` under `[daemon]`,
restart, and open `http://<hub address>:8787`. In Docker, publish `"8787:8787"` (or use
`network_mode: host` on Linux; see [Install with Docker](install-docker.md)).

### The hub refuses a hostname or reverse proxy (`421` / `403`)

```text
This hub does not answer to the name totem.home.arpa. If you reach the hub by that name, add "totem.home.arpa" to allowed_hosts under [daemon] in totem.toml and restart the hub.
```

By default, the hub answers only to `localhost`, `.localhost`, and numeric IP addresses. If you
open it by a LAN hostname or behind a reverse proxy, add that host under `[daemon]`:

```toml
[daemon]
allowed_hosts = ["totem.home.arpa"]
```

Restart the hub. Changes from an unlisted origin are also rejected with `403`; see
[Remote access](remote-access.md#behind-a-reverse-proxy).

### The web app is slow or will not start over plain HTTP (Safari and LAN browsers)

Opening `http://<hub address>:8787` over plain HTTP on your LAN is not a browser secure context,
so WebGPU is unavailable. Totem falls back to WebGL2 on the GPU, which works over plain HTTP.

- **Sluggish rendering or high CPU (especially in Safari):** if hardware WebGL2 is disabled or
  unavailable, the app falls back to CPU drawing. Enable hardware acceleration / WebGL2 in browser
  settings, or put the hub behind HTTPS (which enables WebGPU).
- **`Totem couldn't start in this browser`:** use a current version of Chrome, Edge, Firefox, or
  Safari with JavaScript and WebAssembly enabled.

### The systemd service stops or keeps restarting

Check `systemctl status totem` and `journalctl -u totem -n 50`:

- **Exit code `2` (stopped immediately):** configuration error. systemd does not restart on exit
  code `2` (`RestartPreventExitStatus=2`). Run
  `sudo -u totem totemd check --config /etc/totem/totem.toml` to see the exact fix.
- **Exit code `1` (restarts every 5 seconds):** runtime startup error such as a port conflict,
  unreadable `vault.key`, or data-folder permission error. Check `journalctl -u totem -f`.

## Still stuck

Open an issue at <https://github.com/anomalyco/totem/issues> with the output of `totemd check` and
the log lines around the problem. Remove access tokens, passwords, and private addresses first.
