# Troubleshooting

## First steps

1. **Check the configuration.**

   ```sh
   totemd check
   ```

   It names the configuration file, the data folder, the state and vault files, the web app
   folder, whether a hub is running, and the integrations that will start. It applies the same
   rules the hub applies when it starts each integration, so it also lists the ones that will
   not start: a saved password that is not in the vault where the integration reads it, an
   address outside your home network, or two integrations this version cannot run together.
   Problems come with the section, the setting and a fix. Exit code 0 means OK, 2 means the
   configuration needs fixing.

2. **Read the startup summary.** The hub is up at once and prints which integrations run, which
   are still reaching their devices, and any that already have a problem. Each one still
   starting says in the lines below when it works, or what is wrong:

   ```text
   Totem 0.1.0 is running
     Open      http://127.0.0.1:8787
     Sign in   run `totemd token` for a one-click link
     Running   1 integration
     Starting  Philips Hue (each says here when it works, or what is wrong)
   12:00:05 WARN  Philips Hue is not working: Could not connect: nothing is answering at that address. It keeps trying on its own
   ```

3. **Look at Settings > Integrations in the app**, or run `totem integrations`. Each
   integration says how it is doing, with the reason when something is wrong. The words are
   explained [below](#what-the-integration-states-mean).

   ```sh
   totem integrations
   ```

   ```text
   Integration       State     Detail
   Device discovery  Running
   MQTT              Retrying  Could not connect: the device did not answer in time
   ```

## What the integration states mean

| In the app | In `totem` | What it means |
| --- | --- | --- |
| Starting | Starting | The integration was added a moment ago, or the hub is starting. |
| Working | Running | Connected, and its devices report. |
| Reconnecting | Retrying | It cannot reach its device or service. The reason is shown beside it. The hub tries again after 5 seconds, then 10, 20 and so on, up to every 5 minutes. |
| Not working | Not working | It could not start, or stopped with an error. The reason is shown beside it, and the hub tries again. |
| Turned off | Stopped | You turned it off. Its settings are kept. |

An integration that is not working never stops the hub or the other integrations. `totem status`
and the app's Home screen tell you when one needs attention:

```text
Hub           Totem 0.1.0 at http://127.0.0.1:8787
Status        Running, something needs attention
Integrations  2 integrations, 1 needs attention
Devices       0 devices in 0 rooms
Approvals     Nothing waiting
Problem       MQTT: Could not connect: the device did not answer in time
```

## Logs

- Run from a terminal: the hub writes to the terminal, one line per message:
  `15:18:40 WARN  MQTT is not working: Could not connect: the device did not answer in time. It keeps trying on its own`
- Service install: `journalctl -u totem -f`
- Docker: `docker compose logs -f totem`

More detail: set `log_level = "debug"` under `[daemon]` and restart; debug lines also carry the
details behind each message (attempts, the raw error) as `key=value`. For a log collector, set
`log_format = "json"`, which keeps every detail on every line. The same message is not repeated more than once a minute.

## Health

```sh
curl -s http://127.0.0.1:8787/v1/health
```

```text
{"status":"degraded","version":"0.1.0","integrations":{"running":1,"failed":1},...}
```

`ok` means every integration is working. `degraded` means at least one is retrying; the hub
itself works. This address needs no access token; one that is sent must be valid, or the answer
is `401`.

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

### An integration is not working

The hub keeps running and tries again after 5 seconds, then 10, 20 and so on, up to every 5
minutes. Fix the cause, and it recovers on its own. For an integration added from the app,
select it in **Settings > Integrations** and choose **Change settings** to correct its address.
Common reasons:

- **Could not connect: nothing is answering at that address.** The device is off, or the address
  you gave is wrong. Give the device a fixed address in your router.
- **Could not connect: the device did not answer in time.** Wrong address, or a firewall between
  the hub and the device.
- **A saved sign-in it needs is missing from the vault.** Run `totemd check`: it names the value
  and gives the `totemd vault seal-secret` command that saves it where the hub reads it (for a
  device's key, `/adapters/<the device's name>`). Then restart.
- **The device refused the saved sign-in.** The key or password is wrong or was reset. Save it
  again.
- **Its address is not on your home network, so the hub will not send its saved key there.**
  Device integrations accept only home network addresses (such as `192.168.x.x`, `10.x.x.x` or
  `172.16.x.x` to `172.31.x.x`). Fix the device address, and `allowed_cidrs` if you set it in the
  configuration file.
- **The bridge did not see the button press.** While pairing Philips Hue or Lutron Caseta, press
  the button on the bridge, then select **Continue** within the time the app gives.

### The browser shows "Totem is running" and "The web app is not installed"

The hub did not find the web app's files. Build them as described in
[Install from source](install.md#add-the-web-app), or set `ui_dir` under `[daemon]`. The `Web app`
line of `totemd check` says which folder the hub uses.

### The app says the access token is not valid

```text
That access token is not valid. Check it, or sign in again.
```

Run `totemd token` on the hub's computer and sign in again with the new link. This happens after
the hub made a new access token (the file was deleted and the hub restarted) or you restored a
different data folder.

If the `access-token` file was deleted or replaced while the hub is running, the running hub
still uses the token it started with, so `totemd token` does not make a new one; it says:

```text
The hub's access token file ~/.local/share/totem/access-token is missing, but the running hub still uses the token it started with, so a new file would not let anyone in. Restart the hub: ...
```

Restart the hub. It then makes a new access token, and every app, phone and browser signs in
again with the link from `totemd token`. To keep the old sign-ins instead, put the
`access-token` file back from a backup before you restart.

### The app cannot reach the hub from my phone

The hub listens on `127.0.0.1` by default, which only the hub's own computer can reach. Set
`bind_addr = "0.0.0.0:8787"` under `[daemon]`, restart, and open `http://<hub's address>:8787`. With
Docker, also publish the port on all interfaces (see [Install with Docker](install-docker.md)).

### The service keeps stopping

`systemctl status totem` shows the exit code. Code 2 is a configuration problem and systemd does
not retry it: run `sudo -u totem totemd check --config /etc/totem/totem.toml`.

### Some devices of an integration do not answer

When one device of several stops answering, the integration stays **Working** in the app and
says how many are not answering, such as "1 of 2 devices is not answering". Check that device's
power and address.

## Still stuck

Open an issue at <https://github.com/anomalyco/totem/issues> with the output of `totemd check`
and the log lines around the problem. Remove access tokens, passwords and addresses you do not
want to share first.
