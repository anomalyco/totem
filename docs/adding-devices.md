# Add your first devices

You add devices by adding an **integration**: the part of the hub that talks to one kind of
equipment, such as a Philips Hue bridge or an MQTT broker. Once an integration is working, its
devices appear on the app's Home screen.

Most integrations are added from the app or from the command line; both use the same form and
the same checks. A few, such as the alarm panel or notifications, need choices a form cannot
hold, and you set them up in the configuration file instead. The
[integrations reference](integrations.md#all-integrations) says which is which.

Give your devices a fixed address in your router, so the hub can always find them.

## Add one from the app

1. Open **Settings > Integrations**.
2. If the hub has found the device on your network, it is listed under **Found on your
   network**. Select **Add** beside it, and the address is filled in for you. Otherwise select
   **Add an integration**, then pick it from the list. Type in the search box to find it.
3. Fill in the form: usually the device's address, sometimes a key or password. To add several
   devices of one kind, such as Shelly relays, select **Add another device** for each.
4. For Philips Hue and Lutron Caseta, the next step asks you to press the button on the bridge.
   Press it, then select **Continue**.

![Pairing a Philips Hue bridge, in the app](images/integration-pairing-dark.png)

*Pairing a Philips Hue bridge.*

The app shows **Starting**, then **Connected**. The devices appear on Home as the hub finds them.

Passwords and keys you type go into the hub's vault, an encrypted file. The app never shows them
again. The hub only accepts addresses on your home network, and the integration may contact only
the address you gave it.

Only the hub's own access token or an admin's token can add, change or remove integrations.
Tokens you give to family members, guests and assistants cannot.

### Change, turn off or remove

Select the integration in **Settings > Integrations**:

- **Change settings** opens the same form with your values. Leave a password field empty to keep
  the saved one.
- **Turn off** stops the integration and keeps its settings. **Turn on** starts it again.
- **Remove** stops it, deletes its settings and saved passwords, and removes its devices.

Changes apply right away. You do not restart the hub.

An integration set up in the configuration file shows **Set in the hub's config file**. Change
it in the file, then restart the hub.

## Add one from the command line

`wrath integrations` does on the hub's computer what **Settings > Integrations** does in the
app. See [The command line](cli.md#integrations) for every option.

| In the app | On the command line |
| --- | --- |
| **Found on your network** | `wrath integrations found` |
| **Add an integration**, then search | `wrath integrations available <words>` |
| Fill in the form, then **Add** | `wrath integrations add <integration> --set <key>=<value>` |
| **Add another device** | Number the devices: `--set devices.2.host=192.168.1.22` |
| Type a password | `--secret-env <key>=<variable>`, `--secret-stdin <key>`, or leave it out to be asked |
| Press the bridge's button, then **Continue** | Press it, then press Enter, or run `wrath integrations continue <id>` |
| **Change settings** | `wrath integrations change <integration> --set <key>=<value>` |
| **Turn off**, **Turn on** | `wrath integrations off <integration>`, `wrath integrations on <integration>` |
| **Remove** | `wrath integrations remove <integration>` |

For example, with a Shelly relay at `192.168.1.21` and another at `192.168.1.22`:

```sh
wrath integrations available shelly
wrath integrations add shelly --set devices.1.name=Kitchen --set devices.1.host=192.168.1.21 --set devices.2.name=Porch --set devices.2.host=192.168.1.22
wrath integrations
```

For a Philips Hue bridge, the hub tells you when to press its link button:

```sh
wrath integrations add hue --set host=192.168.1.11
```

```text
Press the link button: Press the round button on top of the bridge, then press Enter.
Press Enter when you have done it, or Ctrl-C to stop.
```

## Add one in the configuration file

Every integration can be written in the configuration file. The hub reads that file when it
starts and never changes it.

### 1. Find your configuration file

```sh
wrathd check
```

The first line names the file, for example `Configuration OK: ~/.config/wrath/wrath.toml`.

### 2. Pick the integration

Find yours in the [integrations reference](integrations.md). Each entry says what you need
(usually the device's address, sometimes a key or password) and gives an example you can paste.

### 3. Add the section

Open the file in a text editor and paste the example at the end. For a Philips Hue bridge at
`192.168.1.11`:

```toml
[hue]
enabled = true
base_url = "https://192.168.1.11"
application_key = "secret://hue-key"
pinned_ca_pem_path = "/home/you/hue-bridge.pem"
allowed_cidrs = ["192.168.1.11/32"]
```

A real Hue bridge uses a certificate from Philips' private CA, so the example also pins the
bridge's certificate; [Philips Hue](integrations.md#philips-hue) shows the one command that
saves it. Pairing in the app saves the same certificate in the vault for you.

`allowed_cidrs` lists the only addresses this integration may contact. `192.168.1.11/32` means
"this one address". The hub refuses to send your devices' data anywhere else.

### 4. Store the key or password

Passwords and keys never go in the configuration file: the hub refuses to start if it finds one
there. You have two ways to provide them.

**In the vault (recommended).** For the Hue bridge, first get a key: press the round link button
on top of the bridge, then within 30 seconds run

```sh
curl -k -X POST https://192.168.1.11/api -d '{"devicetype":"wrath#hub"}'
```

The bridge answers with `"username":"..."`. That value is the key. Save it in the vault under the
name `hue-key`:

```sh
wrathd vault seal-secret --adapter /adapters/hue --name hue-key --kind api-key --allowed-host 192.168.1.11
```

Paste the key, press Enter, then Ctrl+D. The configuration refers to it as
`secret://hue-key`. `wrathd vault list` shows what is saved, never the values.

**In an environment variable.** Write `${NAME}` in the file, for example
`password = "${WRATH_MQTT_PASSWORD}"`, and set that variable where the hub runs. For the
service install, put `WRATH_MQTT_PASSWORD=...` in `/etc/wrath/wrath.env`. A turned-off section
(`enabled = false`) never needs its variables.

The integrations reference says which form each setting accepts.

### 5. Check, then restart

```sh
wrathd check
```

```text
Configuration OK: ~/.config/wrath/wrath.toml
  ...
Integrations that will start (2):
  Device discovery
  Philips Hue
```

If a saved key is missing from the vault, `check` says which integration will not start and
gives the exact `wrathd vault seal-secret` command that saves it where the hub reads it. If
something in the file is wrong, `check` names the section, the setting and the fix, and exits
with code 2:

```text
Problem in wrath.toml
  [sun] has a setting named latitud that the hub does not know
  Fix: check the spelling; settings allowed here are enabled, latitude, longitude, clock_glob, emit_on_start
```

Restart the hub: stop it with Ctrl+C and run `wrathd` again, or
`sudo systemctl restart wrath` for the service, or `docker compose restart wrath` for Docker.

## See your devices

The devices appear on the app's Home screen, and in the terminal:

```sh
wrath devices
```

If an integration cannot reach its device, the hub keeps running. **Settings > Integrations**
shows **Not working** with the reason, and the hub retries from 5 seconds up to every 5 minutes.
See [Troubleshooting](troubleshooting.md#an-integration-is-not-working).

## Next

- [Routines and scenes](routines-and-scenes.md): let your home act on its own.
- [Apple Home](apple-home.md): control these devices from the Home app.
- [The command line](cli.md): the same controls from a terminal.
