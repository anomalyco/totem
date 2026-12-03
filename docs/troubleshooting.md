# Troubleshooting

## First steps

1. **Check the configuration.**

   ```sh
   totemd check
   ```

   It names the configuration file, the data folder, the web app folder, whether a hub is running,
   and the integrations that will start. Problems come with the section, the setting and a fix.
   Exit code 0 means OK, 2 means the configuration needs fixing.

2. **Read the startup summary.** When the hub starts it prints which integrations run and any
   that have a problem:

   ```text
   Totem 0.1.0 is running
     Open      http://127.0.0.1:8787
     Sign in   run `totemd token` for a one-click link
     Running   1 integration
     Problem   hue: could not connect: nothing is answering at that address (retrying in 5s)
   ```

3. **Look at Settings, Integrations in the app.** Each integration shows Working, Reconnecting
   with the reason, or Turned off.

## Logs

- Run from a terminal: the hub writes to the terminal, one line per message:
  `13:35:00 WARN  Philips Hue stopped working: ...`
- Service install: `journalctl -u totem -f`
- Docker: `docker compose logs -f totem`

More detail: set `log_level = "debug"` under `[daemon]` and restart. For a log collector, set
`log_format = "json"`. The same message is not repeated more than once a minute.

## Health

```sh
curl -s http://127.0.0.1:8787/v1/health
```

```text
{"status":"degraded","version":"0.1.0","integrations":{"running":1,"failed":1},...}
```

`ok` means every integration is working. `degraded` means at least one is retrying; the hub
itself works. This address needs no access token.

## Common problems

### The hub will not start

The message names the part that failed, the setting and the fix. Exit code 1.

```text
Totem could not start its HTTP listener: Port 8787 is already in use by another program
  Setting: [daemon] bind_addr
  Fix: stop the other program (or another hub) using port 8787, or set a different port in [daemon] bind_addr
```

```text
Totem could not start its data folder: Another hub is already running with the data folder ~/.local/share/totem
  Setting: [daemon] data_dir
  Fix: stop the other hub first, or give this one its own data_dir
```

### A setting is refused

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

### An integration keeps retrying

The hub keeps running and tries again after 5 seconds, then 10, 20 and so on, up to every 5
minutes. Common reasons:

- **Could not connect: nothing is answering at that address.** The device is off, or the address
  in your configuration is wrong. Give the device a fixed address in your router.
- **Could not connect: the device did not answer in time.** Wrong address, or a firewall between
  the hub and the device.
- **A saved sign-in it needs is missing from the vault.** Save it with `totemd vault seal-secret`,
  using the name after `secret://` and the integration's `/adapters/<name>`, then restart.
- **The device refused the saved sign-in.** The key or password is wrong or was reset. Save it
  again.
- **Cannot read ... (set in [lutron] ca_cert_path): it does not exist.** A file the integration
  needs is missing, or the hub's user cannot read it.
- **An error that mentions "exfiltration triangle" or "internet egress".** The integration's
  address is not on your home network. Device integrations accept only home network addresses
  (such as `192.168.x.x`, `10.x.x.x` or `172.16.x.x` to `172.31.x.x`). Fix `allowed_cidrs` and the
  device address.

### The browser shows "Totem is running" and "The web app is not installed"

The hub did not find the web app's files. Build them as described in
[Install from source](install.md#add-the-web-app), or set `ui_dir` under `[daemon]`. The `Web app`
line of `totemd check` says which folder the hub uses.

### The app says the access token is not valid

```text
That access token is not valid. Check it, or sign in again.
```

Run `totemd token` on the hub's computer and sign in again with the new link. This happens when
the token file was deleted or you restored a different data folder.

### The app cannot reach the hub from my phone

The hub listens on `127.0.0.1` by default, which only the hub's own computer can reach. Set
`bind_addr = "0.0.0.0:8787"` under `[daemon]`, restart, and open `http://<hub's address>:8787`. With
Docker, also publish the port on all interfaces (see [Install with Docker](install-docker.md)).

### The service keeps stopping

`systemctl status totem` shows the exit code. Code 2 is a configuration problem and systemd does
not retry it: run `sudo -u totem totemd check --config /etc/totem/totem.toml`.

### MQTT shows as working while the server is down

The MQTT integration reconnects on its own and does not report itself as failed. The log says
`MQTT transport disconnected` once a minute while it is down.

## Still stuck

Open an issue at <https://github.com/anomalyco/totem/issues> with the output of `totemd check`
and the log lines around the problem. Remove access tokens, passwords and addresses you do not
want to share first.
