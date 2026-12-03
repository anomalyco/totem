# Add your first devices

You add devices by turning on an **integration**: the part of the hub that talks to one kind of
equipment, such as a Philips Hue bridge or an MQTT server. Each integration is a section in your
configuration file. The hub reads that file when it starts.

Adding integrations from the app is being built. This version does not have it: the app's
Settings, Integrations page shows what is set up, and the steps below are how you add one.

## 1. Find your configuration file

```sh
totemd check
```

The first line names the file, for example `Configuration OK: ~/.config/totem/totem.toml`.

## 2. Pick the integration

Find yours in the [integrations reference](integrations.md). Each entry says what you need
(usually the device's address on your network, sometimes a key or password) and gives an example
you can paste.

Give your devices a fixed address in your router, so the hub can always find them.

## 3. Add the section

Open the file in a text editor and paste the example at the end. For a Philips Hue bridge at
`192.168.1.11`:

```toml
[hue]
enabled = true
base_url = "https://192.168.1.11"
application_key = "secret://hue-key"
allowed_cidrs = ["192.168.1.11/32"]
```

`allowed_cidrs` lists the only addresses this integration may contact. `192.168.1.11/32` means
"this one address". The hub refuses to send your devices' data anywhere else.

## 4. Store the key or password

Passwords and keys never go in the configuration file: the hub refuses to start if it finds one
there. You have two ways to provide them.

**In the vault (recommended).** The vault is an encrypted file in the hub's data folder. For the
Hue bridge, first get a key: press the round link button on top of the bridge, then within 30
seconds run

```sh
curl -k -X POST https://192.168.1.11/api -d '{"devicetype":"totem#hub"}'
```

The bridge answers with `"username":"..."`. That value is the key. Save it in the vault under the
name `hue-key`:

```sh
totemd vault seal-secret --adapter /adapters/hue --name hue-key --kind api-key --allowed-host 192.168.1.11
```

Paste the key, press Enter, then Ctrl+D. The configuration refers to it as
`secret://hue-key`. `totemd vault list` shows what is saved, never the values.

**In an environment variable.** Write `${NAME}` in the file, for example
`password = "${TOTEM_MQTT_PASSWORD}"`, and set that variable where the hub runs. For the
service install, put `TOTEM_MQTT_PASSWORD=...` in `/etc/totem/totem.env`. A turned-off section
(`enabled = false`) never needs its variables.

The integrations reference says which form each setting accepts.

## 5. Check, then restart

```sh
totemd check
```

```text
Configuration OK: ~/.config/totem/totem.toml
  ...
Integrations that will start (2):
  Device discovery
  Philips Hue
```

If something is wrong, `check` names the section, the setting and the fix, and exits with code
2:

```text
Problem in totem.toml
  [sun] has a setting named latitud that the hub does not know
  Fix: check the spelling; settings allowed here are enabled, latitude, longitude, clock_glob, emit_on_start
```

Restart the hub: stop it with Ctrl+C and run `totemd` again, or
`sudo systemctl restart totem` for the service, or `docker compose restart totem` for Docker.

## 6. See your devices

The devices appear on the app's Home screen. Settings, Integrations shows
the integration as working.

If the integration cannot reach the device, the hub keeps running, shows the reason in Settings,
Integrations and in the startup summary, and tries again after 5 seconds, then less often, up to
every 5 minutes. See [Troubleshooting](troubleshooting.md).

## Next

- [Apple Home](apple-home.md): control these devices from the Home app.
- [Routines and scenes](routines-and-scenes.md)
