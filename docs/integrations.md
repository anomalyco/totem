# Integrations reference

What each integration connects and how to add it. In the `wrath.toml` examples, addresses
like `192.168.1.11` are placeholders for your own network.

Open **Settings > Integrations > Add an integration** and search by name. The hub includes
the [12 integrations below](#bundled-integrations) and the integrations in the
[configuration reference](#all-integrations). Of those with a `wrath.toml` section, 43 are
added with a short form, and Philips Hue and Lutron Caseta pair with the bridge. The other 8
need settings in `wrath.toml`, such as rules or a cloud sign-in (see
[Add your first devices](adding-devices.md#add-one-in-the-configuration-file)).

Editing an integration (**Change settings** or `wrath integrations change <id>`) updates only
the fields you pass; renaming a device or changing its IP keeps its room, routines, scenes,
history, and saved credentials.

## Bundled integrations

In **Settings > Integrations > Add an integration**, choose a name below, fill in the
form and select **Add**. The hub installs and starts the integration in one step. Enable
the hub's vault first if the form asks for a password, key or token.

| Choose | Connection | What you need |
| --- | --- | --- |
| [August and Yale Access](#wi-fi-locks-sprinklers-and-vehicles) | Cloud | US August access token and API key |
| [CAME Connect](#came-connect) | Cloud | Client ID, client secret, username and password |
| [Ecobee](#ecobee) | Cloud | Existing developer API key and refresh token |
| Govee (lights and plugs) | Cloud | API key from Govee Home under **Profile > Settings > Apply for API Key** |
| Nuki | Home network | Bridge address and token from **Manage Bridge > HTTP API** in the Nuki app |
| [Rachio](#wi-fi-locks-sprinklers-and-vehicles) | Cloud | API key from **Profile** in the Rachio app |
| [Ring](#ring) | Cloud | Refresh token and matching hardware ID |
| [Schlage Encode](#wi-fi-locks-sprinklers-and-vehicles) | Cloud | Allegion access token and API key |
| Somfy TaHoma | Home network | Hub address and local API token from Developer Mode |
| [Tesla](#wi-fi-locks-sprinklers-and-vehicles) | Cloud | North American Fleet API client ID and refresh token |
| TP-Link Kasa | Home network | Plug or power strip on your network. Its address is optional. |
| Yeelight | Home network | Name and address of each bulb or strip |

Nuki and Somfy TaHoma send their tokens unencrypted over your home network. Use them
only on a trusted network. If you already installed a plugin for an integration above,
the hub keeps its files and uses its form.

## All integrations

Integrations with a `wrath.toml` section, by category. For the other integrations, see
[Bundled integrations](#bundled-integrations). **Form** and
**Button press** integrations are added from the app or with `wrath integrations add`; **Config
file** ones in the configuration file. **Real equipment** means it has run in a real home;
**Simulated devices** means it has been tested only against devices simulated from the maker's
published protocol. If one misbehaves with your hardware, please report it. An automated test
checks this table against the hub's own list.

| Integration | Id | Category | How it is added | Tested on |
| --- | --- | --- | --- | --- |
| [Adaptive lighting](#adaptive-lighting) | `adaptive_lighting` | Lights | Form | Simulated devices |
| [Govee](#govee) | `govee` | Lights | Form | Simulated devices |
| [Insteon](#insteon) | `insteon` | Lights | Form | Real equipment |
| [LIFX](#lifx) | `lifx` | Lights | Form | Simulated devices |
| [Lutron Caseta](#lutron-caseta) | `lutron` | Lights | Button press | Real equipment |
| [Meross](#meross) | `meross` | Lights | Form | Simulated devices |
| [Philips Hue](#philips-hue) | `hue` | Lights | Button press | Real equipment |
| [Shelly](#shelly) | `shelly` | Lights | Form | Simulated devices |
| [Sonoff](#sonoff) | `sonoff` | Lights | Form | Simulated devices |
| [TP-Link Kasa and Tapo](#tp-link-kasa-and-tapo) | `tplink` | Lights | Form | Simulated devices |
| [Tuya](#tuya) | `tuya` | Lights | Form | Simulated devices |
| [WiZ](#wiz) | `wiz` | Lights | Form | Simulated devices |
| [WLED](#wled) | `wled` | Lights | Form | Simulated devices |
| [Apple Home](#apple-home) | `homekit` | Bridges and hubs | Form | Simulated devices |
| [Home Assistant](#home-assistant) | `ha_bridge` | Bridges and hubs | Form | Real equipment |
| [HomeKit accessories](#homekit-accessories) | `homekit_controller` | Bridges and hubs | Form | Simulated devices |
| [Linked hubs](configuration.md#linked-hubs) | `federation` | Bridges and hubs | Config file | Simulated devices |
| [Matter](#matter) | `matter` | Bridges and hubs | Form | Simulated devices |
| [MQTT](#mqtt) | `mqtt` | Bridges and hubs | Form | Simulated devices |
| [Z-Wave](#z-wave) | `zwave` | Bridges and hubs | Form | Simulated devices |
| [Zigbee](#zigbee) | `zigbee` | Bridges and hubs | Form | Simulated devices |
| [Google Nest](#google-nest) | `nest` | Climate | Config file | Simulated devices |
| [Heating and cooling](#heating-and-cooling) | `hvac` | Climate | Form | Simulated devices |
| [Battery backup (UPS)](#battery-backup-ups) | `ups` | Energy | Form | Simulated devices |
| [Energy](#energy) | `energy` | Energy | Form | Simulated devices |
| [EV chargers](#ev-chargers) | `ev` | Energy | Form | Simulated devices |
| [Power estimates](#power-estimates) | `powercalc` | Energy | Config file | Simulated devices |
| [Solar and smart meters](#solar-and-smart-meters) | `solar` | Energy | Form | Simulated devices |
| [Alarm panel](#alarm-panel) | `alarm` | Security | Form | Simulated devices |
| [Cameras](#cameras) | `camera` | Security | Form | Simulated devices |
| [Frigate cameras](#frigate-cameras) | `frigate` | Security | Form | Simulated devices |
| [Genie Aladdin Connect](#genie-aladdin-connect) | `aladdin` | Security | Config file | Simulated devices |
| [UniFi](#unifi) | `unifi` | Security | Form | Simulated devices |
| [Bluetooth sensors](#bluetooth-sensors) | `ble` | Sensors | Form | Simulated devices |
| [ESPHome](#esphome) | `esphome` | Sensors | Form | Simulated devices |
| [Presence](#presence) | `presence` | Sensors | Form | Simulated devices |
| [Room presence](#room-presence) | `room_presence` | Sensors | Config file | Simulated devices |
| [Weather](#weather) | `weather` | Sensors | Form | Real equipment |
| [Apple TV](#apple-tv) | `appletv` | Media | Form | Simulated devices |
| [Google Cast](#google-cast) | `cast` | Media | Form | Simulated devices |
| [Media players](#media-players) | `media` | Media | Form | Simulated devices |
| [Smart TVs](#smart-tvs) | `tv` | Media | Form | Simulated devices |
| [Sonos](#sonos) | `sonos` | Media | Form | Simulated devices |
| [Bambu Lab printers](#bambu-lab-printers) | `bambu` | Other | Form | Simulated devices |
| [Calendar](#calendar) | `calendar` | Other | Form | Simulated devices |
| [Helpers](#helpers) | `helpers` | Other | Form | Simulated devices |
| [Irrigation](#irrigation) | `irrigation` | Other | Form | Simulated devices |
| [Notifications](#notifications) | `notify` | Other | Form | Simulated devices |
| [Robot vacuums](#robot-vacuums) | `vacuum` | Other | Form | Simulated devices |
| [Schedules](#schedules) | `scheduler` | Other | Config file | Simulated devices |
| [Sunrise and sunset](#sunrise-and-sunset) | `sun` | Other | Form | Real equipment |
| [Voice control](#voice-control) | `voice` | Other | Config file | Simulated devices |
| [Webhooks and web polling](#webhooks-and-web-polling) | `http` | Other | Config file | Simulated devices |

## Settings most sections share

| Setting | What it does |
| --- | --- |
| `enabled` | `true` starts the integration. Off when left out. |
| `allowed_cidrs` | The only network addresses the integration may contact, like `"192.168.1.11/32"` for one address or `"192.168.1.0/24"` for your whole home network. Only home network addresses are accepted. |
| `allowed_hosts` | For cloud services: the only host names it may contact. |
| `name` | A short name for this integration, used when you save its password in the vault. |
| `owned_prefix` | Where its devices appear inside the hub. Leave the default unless you run two of the same kind. |
| `secret_handle` | A password or key saved in the vault, written `"secret://<name>"`. |

Save a password or key in the vault after you write its `"secret://<secret name>"` in the
section, with:

```sh
wrathd vault seal-secret --name <secret name> --kind password --allowed-host <device address>
```

The command finds the integration that uses that name in `wrath.toml` and saves the value
where the hub reads it. Each section below shows the full command for its example. A saved
value belongs to one reader, written `--adapter /adapters/<reader>`:

- an integration with one entry per device (Tuya, Meross, Shelly, TP-Link, Sonoff, Solar,
  EV chargers, Irrigation, Bambu, HVAC, Frigate and Cameras) reads each device's value as that
  device: `/adapters/<the device's name>`;
- any other integration reads it as itself: `/adapters/<its name setting>`, or the section name
  (with `-` for `_`, like `/adapters/ha-bridge`) when it has none.

`wrathd vault seal-secret` refuses an `--adapter` the hub would never read that name as, and
`wrathd check` lists every saved value the hub would not find, with the command that saves it.
Use `--kind api-key` or `--kind bearer-token` when the maker calls it that. The command reads
the value from what you type, or from an environment variable with `--value-env VAR`.

Contents: [Lights and switches](#lights-and-switches), [Hubs and bridges](#hubs-and-bridges),
[Climate and energy](#climate-and-energy), [Security and cameras](#security-and-cameras),
[Media](#media), [People and presence](#people-and-presence),
[Outdoors and appliances](#outdoors-and-appliances), [Helpers and automation](#helpers-and-automation),
[Notifications and web](#notifications-and-web).

## Lights and switches

### Philips Hue

`[hue]`. Connects to a Philips Hue bridge on your home network. Run in a real home.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Philips Hue**.
Enter the bridge's address, press the round link button on top of the bridge, then select
**Continue**. The hub gets its own key from the bridge and keeps it in the vault.

**You need:** the bridge's address. In the configuration file you also need an application key
from the bridge; [Add your first devices](adding-devices.md#4-store-the-key-or-password) shows
how to get one by pressing the bridge's link button. A real bridge's certificate is issued by
Philips' private CA, so a configuration-file setup also pins the bridge's certificate. The app
saves that certificate in the vault while pairing and needs no file.

Save the bridge's certificate once (the command works on macOS and Linux):

```sh
openssl s_client -connect 192.168.1.11:443 </dev/null 2>/dev/null \
  | openssl x509 -outform PEM > hue-bridge.pem
```

**Devices that appear:** every light, grouped by the rooms you set up in the Hue app, with
on and off, brightness and color temperature. Changes made in the Hue app show up right away.

```toml
[hue]
enabled = true
base_url = "https://192.168.1.11"
application_key = "secret://hue-key"
pinned_ca_pem_path = "/etc/wrath/hue-bridge.pem"
allowed_cidrs = ["192.168.1.11/32"]
```

```sh
wrathd vault seal-secret --adapter /adapters/hue --name hue-key --kind api-key --allowed-host 192.168.1.11
```

| Setting | Default | What it does |
| --- | --- | --- |
| `base_url` | none | The bridge's address, starting with `https://`. |
| `application_key` | none | The bridge key: `"secret://<name>"` from the vault, or `"${VARIABLE}"`. |
| `pinned_ca_pem_path` | none | The bridge's certificate in PEM form. Required for a real bridge set up in this file; pairing in the app stores the same certificate in the vault. |
| `pinned_ca_secret` | none | The vault handle pairing writes for that certificate; leave it out when using `pinned_ca_pem_path`. |
| `allow_insecure_http` | `false` | Explicitly allow cleartext `http://` for a local bridge or emulator. Keep `false` so real bridges stay on pinned HTTPS. |

### Lutron Caseta

`[lutron]`. Connects to a Lutron Caseta Smart Bridge on your home network. Run in a real home.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Lutron Caseta**.
Enter the Smart Bridge's address, press the small button on the back of the bridge, then select
**Continue** within a minute. The hub signs in to the bridge and keeps its certificates in the
vault. You need no certificate files.

Pairing from the app has so far been tested only against a simulated bridge. If it does not
work with yours and you already have the bridge's certificate files, the `_path` settings below
still work.

**You need:** the bridge's address, and to be able to reach the bridge to press its button.

**Devices that appear:** dimmers and switches with on, off and brightness, and occupancy
sensors.

When you pair from the app, the hub saves these settings for you. The three `secret://` names
point at the certificates the hub keeps in the vault:

```toml
[lutron]
enabled = true
host = "192.168.1.12"
ca_cert_secret = "secret://lutron-ca"
client_cert_secret = "secret://lutron-client-cert"
client_key_secret = "secret://lutron-client-key"
allowed_cidrs = ["192.168.1.12/32"]
friendly_paths = true
```

To use certificate files you already have instead of pairing, save each one in the vault
under the name the settings use (the hub reads them as `/adapters/lutron`):

```sh
wrathd vault seal-secret --adapter /adapters/lutron --name lutron-ca --kind password --allowed-host 192.168.1.12 < ca.pem
wrathd vault seal-secret --adapter /adapters/lutron --name lutron-client-cert --kind password --allowed-host 192.168.1.12 < client.pem
wrathd vault seal-secret --adapter /adapters/lutron --name lutron-client-key --kind password --allowed-host 192.168.1.12 < client-key.pem
```

| Setting | Default | What it does |
| --- | --- | --- |
| `host` | none | The bridge's address. |
| `ca_cert_secret`, `client_cert_secret`, `client_key_secret` | none | The bridge's certificate and the hub's own certificate and key, saved in the vault. Pairing from the app sets them. |
| `ca_cert_path`, `client_cert_path`, `client_key_path` | `certs/lutron-*.pem` | Only if you already have the three certificates as files: where they are. The `_secret` settings take their place when set. |
| `server_name` | `"lutron-processor"` | The name in the bridge's certificate. |
| `friendly_paths` | `false` | `true` names devices after their Lutron room and name. |

### Insteon

`[insteon]`. Connects to an Insteon 2413S PowerLinc modem plugged into the hub's computer by USB
or serial cable. Run in a real home.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Insteon**. It
asks for the modem, chosen from the serial ports the hub can see. The configuration file below is
the alternative.

**You need:** the modem's serial port, such as `/dev/ttyUSB0` on Linux. With the service
install, allow the hub to use the port as shown in
[Install as a service](install-systemd.md#the-service-is-locked-down).

**Devices that appear:** dimmers, on and off switches and modules, and thermostats linked to the
modem. Pressing a paddle on a wall switch shows up right away.

At startup the hub asks each thermostat for its temperature. If the reply contains only
temperature, the hub also asks for mode, the active setpoint and humidity. A thermostat
can answer only some of these questions. A battery-powered wireless thermostat that is
asleep may show no data until it wakes and sends a reading.

```toml
[insteon]
enabled = true
serial_port = "/dev/ttyUSB0"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `serial_port` | `"/dev/ttyUSB0"` | The modem's serial port. |
| `devices` | none | Optional names for devices, by Insteon address. |
| `ignore_addresses` | `[]` | Skip old modem links without contacting them. For example, `ignore_addresses = ["AA.BB.CC", "112233"]`. |
| `hide_unresponsive` | `false` | Check devices before listing them. A device that does not answer stays hidden until the next discovery. This can slow startup. |
| `poll_initial_status` | `true` | Ask every device for its state when the hub starts. |

### Shelly

`[shelly]`. Connects to Shelly Gen2 and Gen3 relays, dimmers and roller shutters over your home
network. One entry per device.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Shelly**. It asks
for each device's name, address, type and password (if you set one). Select **Add another device**
for each one after the first. The configuration file below is the alternative.

**You need:** each device's address, and its password if you set one.

**Devices that appear:** switches, lights with brightness, covers (shutters and blinds), power
and energy readings, and temperature.

```toml
[shelly]
enabled = true

[[shelly.devices]]
name = "kitchen-relay"
family = "switch"
device_base_url = "http://192.168.1.21"
owned_prefix = "/shelly/kitchen-relay"
initial_channels = [0]
allowed_cidrs = ["192.168.1.21/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `name` | none | A short name for the device. |
| `family` | `"switch"` | `"switch"`, `"light"` or `"cover"`. |
| `device_base_url` | none | The device's address, `http://` or `https://`. With a password, use `https://`. |
| `initial_channels` | none | The device's channel numbers, starting at 0. Needed for covers. |
| `secret_handle` | none | The device password from the vault. |
| `request_timeout_secs` | `5` | How long to wait for the device. |

### TP-Link Kasa and Tapo

`[tplink]`. Connects to TP-Link Kasa and Tapo plugs, power strips, switches and bulbs on your home
network, with no cloud account. One entry per device.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **TP-Link Kasa and
Tapo**. It asks for each device's name, address, model and type (plug or switch, dimmer, bulb
or power strip). Tapo devices also need your TP-Link
account email and password. Select **Add another device** for each one after the first. The
configuration file below is the alternative.

**You need:** each device's address. Tapo devices also need your TP-Link account email and
password, saved in the vault.

**Devices that appear:** plugs and outlets, dimmers, bulbs with brightness, color and color
temperature, and power readings. Each device is listed as the type you chose from the moment it
is added, so it can be named, put in a room and used in a routine while it is switched off; a
power strip shows its first outlet until it answers, then all of them. A device that answers as
another type says so on the integration's status line.

```toml
[tplink]
enabled = true

[[tplink.devices]]
name = "desk-plug"
transport = "kasa"
kind = "plug"
host = "192.168.1.22"
owned_prefix = "/tplink/desk-plug"
allowed_cidrs = ["192.168.1.22/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `transport` | `"kasa"` | `"kasa"` for older Kasa devices, `"klap"` for Tapo and newer Kasa. |
| `host` | none | The device's address. |
| `kind` | none | What the device is: `"plug"`, `"dimmer"`, `"bulb"` or `"strip"`. It is listed as that before it answers. |
| `family` | detected | Force `"plug"`, `"outlet"`, `"dimmer"` or `"bulb"`. |
| `secret_handle` | none | Sign-in for `"klap"` devices, from the vault. |
| `poll_interval_secs` | `15` | How often to read the device. |

### WLED

`[wled]`. Connects to LED strips running WLED on your home network. One entry per controller.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **WLED**. It asks
for each controller's name and address. Select **Add another device** for each one after the
first. The configuration file below is the alternative.

**You need:** each controller's address.

**Devices that appear:** the strip, with on and off, brightness, color, color temperature,
effect and preset. A strip with two or more segments also shows each segment as a device of its
own, named after the strip and the segment's number, with the same controls but the preset.

```toml
[wled]
enabled = true

[[wled.devices]]
name = "shelf-leds"
device_base_url = "http://192.168.1.91"
owned_prefix = "/wled/shelf-leds"
allowed_cidrs = ["192.168.1.91/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `device_base_url` | none | The controller's address. |
| `initial_segments` | none | Segment numbers to show from the start. |
| `websocket` | `true` | Get changes as they happen. `false` reads the strip every `poll_interval_secs`. |

### LIFX

`[lifx]`. Finds and controls LIFX bulbs on your home network, with no cloud account.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **LIFX**. It asks
for nothing; bulbs are found on their own. You can list bulbs to ask directly, each with a name
and its address. The configuration file below is the alternative.

**You need:** nothing. The bulbs must be on the same network as the hub.

**Devices that appear:** every LIFX bulb, with on and off, brightness, color and color
temperature. A bulb you list is there from the moment it is added, under the name you gave it,
before it answers, so it can be put in a room and used in a routine while it is switched off.

```toml
[lifx]
enabled = true
```

| Setting | Default | What it does |
| --- | --- | --- |
| `static_targets` | none | Bulb addresses to ask directly, like `"192.168.1.40:56700"`, if they are not found on their own. |
| `lights` | none | Bulbs listed from the start, each `{ id = "desk-lamp", target = "192.168.1.40:56700" }`: shown at `/lifx/<id>` before it answers, and asked directly. |
| `transition_ms` | built in | How long a change of color or brightness takes. |
| `discovery_interval_secs` | `30` | How often to look for new bulbs. |
| `poll_interval_secs` | `15` | How often to read each bulb. |

### Govee

`[govee]`. Finds and controls Govee lights on your home network, with no cloud account.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Govee**. It asks
for nothing; lights are found on their own. You can list lights to ask directly by address. The
configuration file below is the alternative.

**You need:** "LAN Control" turned on for each light in the Govee app.

**Devices that appear:** every Govee light with local control, with on and off, brightness,
color and color temperature.

```toml
[govee]
enabled = true
```

| Setting | Default | What it does |
| --- | --- | --- |
| `static_targets` | none | Light addresses to ask directly if they are not found on their own. |
| `discovery_interval_secs` | built in | How often to look for new lights. |
| `poll_interval_secs` | built in | How often to read each light. |

### WiZ

`[wiz]`. Finds and controls WiZ lights and plugs on your home network, with no cloud account.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **WiZ**. It asks
for nothing; lights and plugs are found on their own. You can list lights to ask directly, each
with a name and its address. The configuration file below is the alternative.

**You need:** the lights and plugs set up in the WiZ app and on the same network as the hub.

**Devices that appear:** every WiZ device, with what it can do: a plug turns on and off, a
dimmable white light also has brightness, a tunable white light also has color temperature, and
a color light has color too. A light you list is there from the moment it is added, under the
name you gave it, before it answers, so it can be put in a room and used in a routine while it
is switched off.

```toml
[wiz]
enabled = true
lights = [{ id = "porch", target = "192.168.1.60:38899" }]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `static_targets` | none | Addresses to ask directly, like `"192.168.1.60:38899"`, if a device is not found on its own. |
| `lights` | none | Lights listed from the start, each `{ id = "porch", target = "192.168.1.60:38899" }`: shown at `/wiz/<id>` before it answers, and asked directly. |
| `broadcast_addr` | `255.255.255.255:38899` | Where the hub asks who is on the network. |
| `discovery_interval_secs` | `30` | How often to look for new devices. |
| `poll_interval_secs` | `15` | How often to read each device. |

### Sonoff

`[sonoff]`. Connects to Sonoff switches and plugs in DIY (LAN) mode, with no cloud account. One
entry per device.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Sonoff**. It asks
for each device's name, address, device ID, whether it is a dimmer, and its device key. Select
**Add another device** for each one after the first. The configuration file below is the
alternative.

**You need:** each device's address and device ID. Devices that encrypt their messages also
need their device key, saved in the vault.

**Devices that appear:** switches, plugs, dimmers, and power, temperature and humidity
readings. Each device is listed as a switch, or a dimmer when **Dimmer** is on, from the moment
it is added, before it answers; its readings follow when it does. A device that answers as
something else (a dimmer, or a switch with several channels) says so on the integration's
status line.

```toml
[sonoff]
enabled = true

[[sonoff.devices]]
name = "basement-switch"
owned_prefix = "/sonoff/basement-switch"
host = "192.168.1.101"
device_id = "1000abcdef"
allowed_cidrs = ["192.168.1.101/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `host` | none | The device's address. |
| `device_id` | none | The device's eWeLink ID. |
| `sealed` | `false` | `true` when the device encrypts its messages. Needs `secret_handle`. |
| `dimmer` | `false` | `true` for a dimmer. |
| `secret_handle` | none | The device key from the vault. |

### Meross

`[meross]`. Connects to Meross plugs, power strips, bulbs and garage door openers on your home
network. One entry per device.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Meross**. It asks
for each device's name, address, type and device key. Select **Add another device** for each one
after the first. The configuration file below is the alternative.

**You need:** each device's address and its device key, saved in the vault.

**Devices that appear:** switches and outlets, bulbs with brightness and color, power
readings, and garage doors (which ask you to confirm before they move). Each device is listed as
the type you chose from the moment it is added, before it answers; a power strip's other outlets
follow when it does. A device that answers as another type says so on the integration's status
line.

```toml
[meross]
enabled = true

[[meross.devices]]
name = "garage"
owned_prefix = "/meross/garage"
host = "192.168.1.102"
family = "garage"
secret_handle = "secret://meross_garage_key"
allowed_cidrs = ["192.168.1.102/32"]
```

Save the device key as the device: the hub reads each Meross key as `/adapters/<the device's
name>`, here `/adapters/garage`:

```sh
wrathd vault seal-secret --adapter /adapters/garage --name meross_garage_key --kind password --allowed-host 192.168.1.102
```

| Setting | Default | What it does |
| --- | --- | --- |
| `host` | none | The device's address. |
| `family` | detected | Force `"plug"`, `"outlet"`, `"bulb"` or `"garage"`. |
| `garage_channels` | `1` | How many garage doors the opener controls. |
| `secret_handle` | none | The device key from the vault. Required. |

### Tuya

`[tuya]`. Connects to Tuya-based Wi-Fi plugs, bulbs, fans and blinds on your home network, without
the Tuya cloud. One entry per device.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Tuya**. It asks
for each device's name, address, device ID, local key and protocol version. Select **Add another
device** for each one after the first. The configuration file below is the alternative.

**You need:** each device's address, device ID and local key (saved in the vault), and which of
the device's numbered data points does what. The local key and data points come from the Tuya
developer site for your account.

**Devices that appear:** what you map: switches, outlets, brightness, color, color
temperature, blinds, fans and power. A device added in the app is a plug or switch. Each one is
listed from the moment it is added, before it answers; power readings follow when it does. A
device that answers without a data point it was set up with says so on the integration's status
line.

```toml
[tuya]
enabled = true

[[tuya.devices]]
name = "fan"
owned_prefix = "/tuya/fan"
host = "192.168.1.95"
version = "3.3"
device_id = "bf0123456789abcdef"
secret_handle = "secret://tuya_fan_key"
dp_map = '{"bindings": [{"dp": 1, "surface": "switch", "channel": 0}]}'
allowed_cidrs = ["192.168.1.95/32"]
```

Save the local key as the device: the hub reads each Tuya key as `/adapters/<the device's name>`,
here `/adapters/fan`:

```sh
wrathd vault seal-secret --adapter /adapters/fan --name tuya_fan_key --kind password --allowed-host 192.168.1.95
```

| Setting | Default | What it does |
| --- | --- | --- |
| `host` | none | The device's address. |
| `version` | `"3.3"` | The device's protocol version: `"3.3"`, `"3.4"` or `"3.5"`. |
| `device_id` | none | The device ID. |
| `secret_handle` | none | The local key from the vault. Required. |
| `dp_map` | none | Which data point does what, as shown above. `surface` is `switch`, `brightness`, `color`, `color_temp`, `blind`, `fan` or `power`. |

### Adaptive lighting

`[adaptive_lighting]`. Changes the brightness and warmth of your lights through the day, bright
and cool at midday, dim and warm in the evening. Needs [Sunrise and sunset](#sunrise-and-sunset)
turned on.

**Add it:** in **Settings > Integrations**, choose **Adaptive lighting** and enter each room
name as shown in Rooms. New lights join automatically. For a zone with several rooms or
individual lights, use `wrath.toml` instead.

**You need:** lights that support brightness or color temperature, grouped into zones.

**Devices that appear:** one switch per zone, so you can turn the adjustment on and off.
Changing a light by hand pauses the adjustment for that light.

```toml
[sun]
enabled = true
latitude = 52.37
longitude = 4.90

[adaptive_lighting]
enabled = true

[[adaptive_lighting.zones]]
name = "upstairs"
rooms = ["Gästrum", "Office"]

[[adaptive_lighting.zones.lights]]
path = "/hue/rooms/living-room/floor-lamp"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `zones` | none | Groups of lights, each with a `name` and `rooms`, `lights` or both. |
| `zones.rooms` | none | Room names or stable room ids. Use ids to keep matching after a room is renamed and the hub restarts. An explicit light takes precedence. |
| `zones.lights.path` | none | A light's full name in the hub, as listed by the API (`GET /v1/devices`, field `path`). |

## Hubs and bridges

### Home Assistant

`[ha_bridge]`. Connects to a Home Assistant server on your home network and brings its devices
into Wrath. Run in a real home.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Home Assistant**.
It asks for the Home Assistant address, its port if it is not 8123, and the access token. Leave
**Watch only** on to only read. The configuration file below is the alternative.

**You need:** the server's address and a long-lived access token, created in Home Assistant
under your profile, Security, Long-lived access tokens.

**Devices that appear:** Home Assistant's lights, switches, covers, climate devices, sensors and
more, in the rooms you set up there. By default Wrath only reads: it never sends a command to
Home Assistant.

```toml
[ha_bridge]
enabled = true
ws_url = "ws://192.168.1.10:8123/api/websocket"
token = "${WRATH_HOME_ASSISTANT_TOKEN}"
allowed_cidrs = ["192.168.1.10/32"]
read_only = true
```

Set `WRATH_HOME_ASSISTANT_TOKEN` where the hub runs, or save the token in the vault with
`--adapter /adapters/ha-bridge` and write `token = "secret://<name>"`.

| Setting | Default | What it does |
| --- | --- | --- |
| `ws_url` | none | The server's address, ending in `/api/websocket`. |
| `token` | none | The access token: `"${VARIABLE}"` or `"secret://<name>"`. |
| `read_only` | `true` | `false` lets Wrath control Home Assistant's devices too. |

### MQTT

`[mqtt]`. Connects to an MQTT server on your home network and brings in the devices that announce
themselves there, from tools such as Tasmota or ESPHome set up for MQTT.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **MQTT**. It asks
for the broker's address, and its port, user name and password if it needs them. The configuration
file below is the alternative.

**You need:** the MQTT server's address, and a user name and password if it requires them.

**Devices that appear:** by default, the hub looks for announcements under `homeassistant/`,
including when you add MQTT in the app. If your devices announce under `wrath/`, set
`discovery_prefix = "wrath"` in the configuration file.

```toml
[mqtt]
enabled = true
host = "192.168.1.20"
username = "wrath"
password = "${WRATH_MQTT_PASSWORD}"
discovery_prefix = "homeassistant"
allowed_cidrs = ["192.168.1.20/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `host` | none | The MQTT server's address. |
| `port` | `1883` | The MQTT server's port. |
| `username` | none | User name, if needed. |
| `password` | none | Password: `"${VARIABLE}"` or `"secret://<name>"` saved for `/adapters/mqtt`. A password needs a `username`. |
| `discovery_prefix` | `"homeassistant"` | The topic prefix devices announce themselves under. |
| `client_id` | `"wrath-daemon"` | The name the hub uses on the MQTT server. |
| `tls` | `false` | Set to `true` to connect to the MQTT server over TLS (usually port `8883`). |
| `ca_pem_path` | none | Path to a PEM CA certificate file to trust when `tls = true`. When omitted, the system trust store is used. |
| `skip_z2m_bridge_devices` | `true` when `[zigbee]` is enabled, otherwise `false` | Skip devices announced by Zigbee2MQTT over MQTT discovery so they are not mounted twice when `[zigbee]` is also enabled. |

If the MQTT server cannot be reached, Settings and `wrath integrations` show MQTT as
**Retrying** with the reason, such as `Could not connect: that address cannot be reached from
this network`, and the hub keeps trying on its own, less often over time.

### Zigbee

`[zigbee]`. Connects to Zigbee devices either through a Zigbee2MQTT bridge and its MQTT server
(`mode = "z2m"`, the default), or directly through a local serial-over-TCP EZSP bridge using the
hub's built-in native Zigbee coordinator (`mode = "native"`).

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Zigbee**. It asks
for the address of the MQTT broker Zigbee2MQTT uses, and its user name and password if it needs
them. The configuration file below is the alternative.

**You need:** for `"z2m"` mode, Zigbee2MQTT running with your Zigbee stick, and its MQTT server's
address, user name and password. For `"native"` mode, `[vault]` turned on (`enabled = true`) so
Zigbee network keys are sealed in the vault, plus a local serial-over-TCP EZSP bridge address in
`stream_addr` (for example `127.0.0.1:6638`; non-local addresses are refused).

**Devices that appear:** lights, plugs, locks, blinds, thermostats, and contact, motion,
temperature, humidity, light, leak, smoke and battery readings, and buttons.

```toml
[zigbee]
enabled = true
host = "192.168.1.20"
allowed_cidrs = ["192.168.1.20/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `mode` | `"z2m"` | `"z2m"` connects through Zigbee2MQTT over MQTT; `"native"` runs the hub's built-in Zigbee coordinator backed by the vault (requires `[vault]` with `enabled = true`). |
| `stream_addr` | none | Local TCP address of a serial-over-TCP EZSP bridge for `"native"` mode (for example `"127.0.0.1:6638"`). Must be a loopback or home-network address. |
| `host` | none | The MQTT server's address (used in `"z2m"` mode). |
| `port` | `1883` | The MQTT server's port (used in `"z2m"` mode). |
| `username`, `password` | none | MQTT sign-in (used in `"z2m"` mode). The password is `"${VARIABLE}"` or `"secret://<name>"`. |
| `topic_prefix` | `"zigbee2mqtt"` | Zigbee2MQTT's base topic (used in `"z2m"` mode). |
| `declared_devices` | none | Locks, blinds and covers to show from the start in `"z2m"` mode: `{ friendly_name = "Front door", capabilities = ["lock"] }`. |

### Z-Wave

`[zwave]`. Connects to Z-Wave devices through a Z-Wave JS server, which runs with your Z-Wave
stick.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Z-Wave**. It asks
for the Z-Wave JS server's address and port. The configuration file below is the alternative.

**You need:** Z-Wave JS server (or Z-Wave JS UI with its server turned on) and its address.

**Devices that appear:** switches, dimmers, locks, thermostats, covers and sensors on your
Z-Wave network.

```toml
[zwave]
enabled = true
server_url = "ws://127.0.0.1:3000"
allowed_cidrs = ["127.0.0.1/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `server_url` | `"ws://127.0.0.1:3000"` | The Z-Wave JS server's address. |

### Matter

`[matter]`. Connects to Matter devices either through a Matter server (python-matter-server or
matterjs-server) running next to the hub (`mode = "sidecar"`, the default), or directly over local
UDP using the hub's built-in Matter controller (`mode = "native"`).

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Matter**. It asks
for the Matter server's address and port. The configuration file below is the alternative.

**You need:** for `"sidecar"` mode, a Matter server running with your devices already commissioned
to it. For `"native"` mode, `[vault]` turned on (`enabled = true`) so Matter fabric keys are sealed
in the vault.

**Devices that appear:** lights with on and off, brightness and color temperature, locks,
thermostats, sensors and more as Matter devices report them.

```toml
[matter]
enabled = true
ws_url = "ws://127.0.0.1:5580/ws"
allowed_cidrs = ["127.0.0.1/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `mode` | `"sidecar"` | `"sidecar"` connects to an external Matter server at `ws_url`; `"native"` runs the hub's built-in Matter controller backed by the vault (requires `[vault]` with `enabled = true`). |
| `ws_url` | `"ws://127.0.0.1:5580/ws"` | The Matter server's address (used in `"sidecar"` mode). |
| `bind_addr` | `"[::]:0"` | Optional local UDP bind address for `"native"` mode. |
| `paa_trust_dir` | none | In `"native"` mode, the hub loads PEM or DER Product Attestation Authority (PAA) root certificates from this folder to commission certified devices. See [Matter configuration](configuration.md#matter) for native setup and Linux routing (RFC 4191). |

### ESPHome

`[esphome]`. Connects to one ESPHome device directly over its native connection. When `[discovery]`
is enabled, the hub also parses local `_esphomelib._tcp` mDNS advertisements (TXT metadata and
Noise encryption support) and rejects non-local IP addresses.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **ESPHome**. It
asks for the device's address, and its encryption key if it uses one. The configuration file below
is the alternative.

**You need:** the device's address, and its encryption key if the device uses one (it is in the
device's ESPHome configuration under `api: encryption: key`).

**Devices that appear:** everything the device exposes: lights, switches, sensors, binary
sensors, climate, covers and buttons. The hub reports W or kW as watts and Wh or kWh as
kilowatt-hours alongside the original readings. To include a meter in [Energy](#energy), bind
its sensor path (for example, `/esphome/sensor/meter`) to a role in `[[energy.bindings]]`.

```toml
[esphome]
enabled = true
host = "192.168.1.41"
encryption_key = "${WRATH_ESPHOME_KEY}"
allowed_cidrs = ["192.168.1.41/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `host` | none | The device's address. |
| `port` | `6053` | The device's port. |
| `encryption_key` | none | `"${VARIABLE}"` or `"secret://<name>"`. Leave it out for a device without encryption. |
| `expected_node_name` | none | Refuse a device that reports a different name. |

### HomeKit accessories

`[homekit_controller]`. Pairs the hub with a HomeKit accessory on your network, so you control
it from Wrath. The accessory must not be paired with the Home app at the same time.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **HomeKit
accessories**. It asks for the accessory's address, port and setup code. The configuration file
below is the alternative.

**You need:** the accessory's address and port, and the 8-digit setup code on its label.

**Devices that appear:** the accessory's lights, switches, sensors and other services.

```toml
[homekit_controller]
enabled = true
target = "192.168.1.31:51827"
setup_code = "${WRATH_ACCESSORY_CODE}"
```

Set `WRATH_ACCESSORY_CODE` to the code, like `482-19-637`. It is used for the first pairing
only. To add more accessories, use `[[homekit_controllers]]` entries with the same settings.

| Setting | Default | What it does |
| --- | --- | --- |
| `target` | none | The accessory's address and port. |
| `setup_code` | none | The setup code: `"${VARIABLE}"` or `"secret://<name>"`. |
| `pairing_store_path` | `<data_dir>/homekit-controller-pairings.json` | Where the pairing is kept when `[vault]` is off. When `[vault]` is on, pairings are sealed in the vault and any existing file here is moved into the vault automatically. |

When `[discovery]` is enabled, `_hap._tcp` announcements automatically refresh accessory
configuration updates (`c#`) and local address moves.

### Apple Home

`[homekit]`. The reverse of HomeKit accessories: makes your Wrath devices appear in Apple's Home
app. See [Apple Home](apple-home.md) for the whole setup.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Apple Home**. It
asks for nothing. The app then shows the pairing code and a QR code to scan in the Home app. The
configuration file below is the alternative.

**You need:** an iPhone, iPad or Mac on the same network.

**Devices that appear:** Apple Home shows individual devices within `scope` by default.
In **Settings > Integrations > Apple Home**, use **Exclusions** to skip one device
(`/home/insteon/hall-switch`) or a whole branch (`/home/hue/**`) already paired with Apple Home.
Turn on **Include groups** (`include_groups = true`) to show room and zone lights as separate accessories.

By default, Apple Home needs your approval in Wrath to operate garage doors, locks, alarms and
valves. To let paired controllers operate these devices directly, turn on **Allow direct control**
or set `allow_critical_control = true` under `[homekit]`. This applies to everyone who can operate
them in Apple Home. See [Apple Home](apple-home.md).

When `[vault]` is enabled, bridge keys and paired controllers are sealed in the vault and any
existing `homekit-pairings.json` file is moved into the vault automatically.

```toml
[homekit]
enabled = true
bind_addr = "[::]:51826"
bridge_name = "Wrath"
exclude = ["/home/hue/**"]
```

The default listens on IPv4 and IPv6 when both are available. On a hub without IPv6 it
falls back to IPv4. An existing `0.0.0.0:51826` setting stays IPv4-only. Set a specific
address to listen on and advertise just that address.

### Ecobee

**Start with [HomeKit accessories](#homekit-accessories)** if your thermostat supports HomeKit.
Pair it on your home network using its HomeKit setup code. This works locally without the
Ecobee cloud or a developer key.

If you already have an [Ecobee API key](https://www.ecobee.com/home/developer/api/), you can
enable the hub's vault and choose **Ecobee** in
**Settings > Integrations > Add an integration**. Enter your API key
and the refresh token issued when you authorized your application. The vault renews the sign-in.

Each thermostat reports temperature and humidity. Change its mode or hold a temperature
until the next scheduled change. Remote SmartSensors report temperature and occupancy.

### CAME Connect

To list gates from your [CAME Connect account](https://www.cameconnect.net/), enable the
hub's vault and choose **CAME Connect** in **Settings > Integrations > Add an integration**.
Enter your client ID, client secret, username and password. The vault handles sign-in
and renewal.

You can see whether the gate is open, closed, moving or offline, and ask it to open, close
or stop. The hub protects each gate as a **Critical** device as soon as it appears. Family
members need approval to move it. Assistants cannot open it.

A gate appears only when its own command list in CAME Connect names a full opening
(`opentotal`), `close` and `stop`, each with a number of its own. The plugin sends the numbers
that list gives, because they differ between control boards and installations. The gateway and
other devices on the account are left out, and so is a gate whose list does not name all three
or gives two of them the same number. A gate that stands part way open shows as stopped.

The hub reads each gate's list again every 15 minutes and after a restart. If a control board
is set up again and its list changes, the gate follows the new numbers. If the new list can no
longer run the gate, the gate stays in the app and still shows its state, but the hub sends it
nothing until its list names all three again.

The Ecobee and CAME Connect plugins have been tested with simulated services only. The CAME
replies they are tested against follow what owners have published: a
[ZN7 board's command list](https://github.com/sdeagh/came_connect/pull/27) and
[status entries](https://github.com/sdeagh/came_connect/pull/26), the
[status codes](https://community.home-assistant.io/t/came-connect-new-custom-integration/927639/7)
and an [installation numbered the other way round](https://github.com/jasonmadigan/came-connect#commands).

### Ring

The Ring integration lists the doorbells in your Ring account. Each one reports button
presses, motion and its battery level. The hub reads Ring's cloud the
way Ring's own app does. Ring publishes no interface for this, so it can stop working whenever
Ring changes its service, and it has so far been tested only against a simulated service.

Enable the hub's vault, then choose **Ring** in **Settings > Integrations > Add an integration**.
Enter a refresh token for your account and the hardware ID it was created with.
The hub does not sign in to Ring for you:
Ring asks for a verification code when you sign in, so the token comes from a tool that
signs in on your behalf. Ring replaces the token every time it is used and the vault keeps the
newest, so a token saved here cannot also be used anywhere else.

A press shows as a button press on the doorbell, up to 20 seconds after it happened, and can
start a routine. Every press does, also when two come close together. Motion shows for a
minute after Ring records it. Battery level and whether the doorbell is online are read every
15 minutes. A doorbell that was offline then shows as back as soon as Ring records a press or
motion from it, and a press is passed on either way. There is no video, and nothing on the
doorbell can be changed from the hub.

### Wi-Fi locks, sprinklers and vehicles

Enable the hub's vault, then choose one of the following integrations in
**Settings > Integrations > Add an integration**. These integrations have been tested
against simulated services only. The hub treats locks and irrigation valves as **Critical**.
Family members need approval to operate them.

- **August and Yale Access**: enter the
  access token and API key for the [US August service](https://nolanbrown.medium.com/august-lock-rest-apis-the-basics-7ec7f31e7874).
  Lock or unlock a door and check its battery. DoorSense reports open or closed separately
  from the bolt.
- **Schlage Encode**: enter an Allegion access token
  and API key for [Encode Wi-Fi locks](https://community.home-assistant.io/t/schlage-encode-wifi/108826?page=3).
  Lock or unlock a door and check its battery. Both lock plugins use unofficial interfaces
  that can change. Replace expired access tokens in Settings.
- **Rachio**: enter your [Rachio API key](https://rachio.readme.io/reference/authentication).
  Each zone has a valve. A run defaults to 10 minutes. Set `set_duration_secs` to a positive
  number of whole seconds, capped at 1,800. Disabled zones cannot start.
  **Stopping any zone stops all watering on its controller.**
- **Tesla**: enter your North American Fleet API client ID
  and a refresh token from [Tesla's browser authorization flow](https://developer.tesla.com/docs/fleet-api/authentication/third-party-tokens).
  Tesla requires a browser redirect, which the vault's direct PKCE S256 sign-in cannot handle.
  Authorize your app once. The vault rotates the token. Request `openid`,
  `offline_access`, `vehicle_device_data`, `vehicle_cmds` and `vehicle_charging_cmds`.
  Check the locks, charge level and cabin temperature. The switch starts or stops charging.
  Lock and charging commands work only on vehicles that accept direct REST commands.
  The plugin cannot [sign vehicle commands](https://developer.tesla.com/docs/fleet-api/endpoints/vehicle-commands).
  Fleet API calls can incur charges. The plugin polls every five minutes and never sends a wake command.

### Genie Aladdin Connect

`[aladdin]`. Connects to Genie garage door openers through the Aladdin Connect cloud service.
Tested against simulated devices built from the published service description; it has not yet
been run against a live Genie account.

**Add it:** in the configuration file, as below. Genie Aladdin Connect needs a sign-in with your
Genie account, which the app can't do.

**You need:** an Aladdin Connect account and its sign-in saved in the vault.

**Devices that appear:** each garage door, with open and close. The hub waits until the door
reports it has finished moving before it says it is done, and asks you to confirm first.

```toml
[aladdin]
enabled = true
api_mode = "genie_mobile"
api_base_url = "https://api.example.com"
secret_handle = "secret://aladdin_oauth"
allowed_hosts = ["api.example.com"]
initial_doors = ["main"]
```

Save the Genie sign-in for `/adapters/aladdin`, with the token address your Genie account uses:

```sh
wrathd vault seal-oauth --adapter /adapters/aladdin --name aladdin_oauth --token-url <token address> --allowed-host api.example.com
```

| Setting | Default | What it does |
| --- | --- | --- |
| `api_mode` | `"legacy_rest"` | `"genie_mobile"` or `"genie_oauth2"` for current Genie accounts. |
| `api_base_url` | none | The service address for your account type. |
| `secret_handle` | `"secret://aladdin_oauth"` | The account sign-in from the vault: `secret://` and one name of letters, digits, `.`, `_` and `-`. |
| `allowed_hosts` | none | The service's host, matching `api_base_url`. Needed for `"genie_mobile"` and `"genie_oauth2"`; without it the hub sends the sign-in only to `127.0.0.1`. |
| `api_key_secret_handle` | none | The service key from the vault, for `"genie_oauth2"`. |
| `initial_doors` | none | Door IDs to show from the start: letters, digits, `-` and `_` only, like `"main"`. |
| `confirm_timeout_secs` | `45` | How long to wait for a door to finish moving before reporting a problem, up to `60`. |

### Google Nest

`[nest]`. Connects to Nest thermostats, cameras and doorbells through Google's Smart Device
Management service. This is a cloud integration.

**Add it:** in the configuration file, as below. Google Nest needs a sign-in with your Google
account, which the app can't do.

**You need:** a Google Device Access project, its project ID,
and a Google sign-in for it saved in the vault with `wrathd vault seal-oauth`.

**Devices that appear:** thermostats with temperature and humidity, and motion, person and
doorbell alerts from cameras and doorbells.

```toml
[nest]
enabled = true
project_id = "example-project-id"
secret_handle = "secret://nest-oauth"
```

```sh
wrathd vault seal-oauth --adapter /adapters/nest --name nest-oauth --token-url https://oauth2.googleapis.com/token --client-id <client id> --client-secret-env NEST_CLIENT_SECRET --allowed-host smartdevicemanagement.googleapis.com --allowed-host oauth2.googleapis.com
```

| Setting | Default | What it does |
| --- | --- | --- |
| `project_id` | none | Your Device Access project ID. |
| `secret_handle` | `"secret://nest-oauth"` | The Google sign-in from the vault. |
| `pubsub_subscription` | none | Your Pub/Sub subscription, for alerts as they happen. |
| `poll_interval_secs` | built in | How often to read the devices. |

## Climate and energy

### Heating and cooling

`[hvac]`. Connects to Midea-family air conditioners (also sold as MrCool and Carrier) and Venstar
ColorTouch thermostats on your home network. One entry per unit.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Heating and
cooling**. It asks for each unit's name, address and type. Select **Add another device** for each
one after the first. The configuration file below is the alternative.

**You need:** each unit's address. Older Midea units (protocol 2) also need their token and key,
saved in the vault.

**Devices that appear:** a thermostat with mode, target and current temperature and humidity,
plus a comfort reading. The thermostat is listed from the moment it is added, before it answers;
the comfort reading follows when it does. A unit that answers but not as the type chosen says so
on the integration's status line.

```toml
[hvac]
enabled = true

[[hvac.controllers]]
name = "hallway-thermostat"
owned_prefix = "/hvac/hallway"
kind = "venstar"
host = "192.168.1.104"
allowed_cidrs = ["192.168.1.104/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `kind` | `"midea"` | `"midea"` or `"venstar"`. |
| `host` | none | The unit's address. |
| `midea_version` | `"3"` | `"2"` or `"3"`. |
| `venstar_unit` | `"fahrenheit"` | `"fahrenheit"` or `"celsius"`. |
| `secret_handle` | none | Token and key for Midea protocol 2. |

### Solar and smart meters

`[solar]`. Reads solar inverters and meters on your home network: Enphase Envoy and IQ Gateway,
inverters and meters that speak SunSpec over Modbus, and smart meters with a P1 port. One entry
per device. It only reads.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Solar and smart
meters**. Choose a type and enter the address. Leave **Port** blank to use the default.
For a smart meter reader that publishes to MQTT, add [MQTT](#mqtt) first, then choose
**MQTT broker** and enter the exact topic instead of an address and port.

**You need:** the device's address or its MQTT topic. An Enphase gateway also needs its access
token, saved in the vault.

**Devices that appear:** power and energy readings for production, consumption and the grid,
and battery level where there is one. From the moment a device is added, before it answers, it
is listed with the reading every device of its type has: production for an Envoy or an
inverter, what is taken from the grid for a smart meter reader. Its other readings follow when
it answers. A device that answers but not as the type chosen says so on the integration's
status line.

```toml
[solar]
enabled = true

[[solar.devices]]
name = "roof"
owned_prefix = "/solar/roof"
dialect = "envoy"
host = "192.168.1.97"
secret_handle = "secret://envoy_token"
allowed_cidrs = ["192.168.1.97/32"]
```

Save the Enphase access token as the device, `/adapters/roof` here:

```sh
wrathd vault seal-secret --adapter /adapters/roof --name envoy_token --kind password --allowed-host 192.168.1.97
```

| Setting | Default | What it does |
| --- | --- | --- |
| `dialect` | `"envoy"` | `"envoy"`, `"sunspec"` or `"dsmr"`. |
| `host` | none | Device address for direct connections. Omit for MQTT. |
| `port` | `0` | Direct connection port in `[[solar.devices]]`. Zero or omitted selects Envoy 443, SunSpec 502 or DSMR 1502. |
| `transport` | `"tcp"` | DSMR: a serial-to-TCP bridge or `"mqtt"` for a reader on the enabled `[mqtt]` broker. |
| `topic` | none | Required for MQTT. One case-sensitive topic without wildcards. |
| `meter_role` | `"grid"` | For a SunSpec meter: what it measures. |
| `secret_handle` | none | The Envoy access token from the vault. |
| `poll_interval_secs` | `15` | How often to poll. For MQTT the meter is marked offline after four intervals without a valid telegram. |

For a P1/HAN reader that publishes to MQTT, add a device to the enabled solar section.
If you already have an `[mqtt]` section, keep it and add just the `[[solar.devices]]` entry.

```toml
[mqtt]
enabled = true
host = "192.168.1.20"
allowed_cidrs = ["192.168.1.20/32"]

[[solar.devices]]
name = "grid"
owned_prefix = "/solar/grid"
dialect = "dsmr"
transport = "mqtt"
topic = "meter/telegram"
```

Wrath reads both plaintext DSMR (one complete telegram per message) and packed, compressed
DSMR from Tibber Pulse firmware 1.0.8 on the same topic. It skips status messages and checks
each telegram's CRC. After a reconnect, packed readings resume at the next zlib header.

The meter uses the broker's port, sign-in and TLS settings with its own client ID.
Its resolved address must be local and allowed by both sets of CIDRs. For TLS,
the certificate must cover that IP address because Wrath connects to the checked IP.

For both connections, import and export use the billing totals `1-0:1.8.0` and `1-0:2.8.0`
in kWh. If one is missing, Wrath adds tariffs 1 and 2 for that direction when both are present.

### EV chargers

`[ev]`. Controls electric car chargers on your home network: OpenEVSE chargers, and chargers that
speak OCPP 1.6, which connect to the hub. One entry per charger.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **EV chargers**. It
asks for each charger's name, address and password. Select **Add another device** for each one
after the first. The configuration file below is the alternative.

**You need:** an OpenEVSE charger's address, or for OCPP, to point the charger at the hub's
address and port.

**Devices that appear:** the charger, with charging on and off, current limit, power and
energy.

```toml
[ev]
enabled = true

[[ev.chargers]]
name = "driveway"
owned_prefix = "/ev/driveway"
transport = "openevse"
host = "192.168.1.98"
max_amps = 32
allowed_cidrs = ["192.168.1.98/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `transport` | `"openevse"` | `"openevse"` or `"ocpp"`. |
| `host` | none | The OpenEVSE charger's address. |
| `bind`, `port` | `"127.0.0.1"`, built in | Where the hub listens for an OCPP charger. |
| `min_amps`, `max_amps` | built in | The range of current the hub may set. |
| `secret_handle` | none | The OpenEVSE password, if set. |

### Energy

`[energy]`. Adds up power and energy readings from your meters and works out cost with your
prices. It reads what other integrations report and talks to no device.

**Add it:** in **Settings > Integrations > Energy**, assign each meter a role and enter
your currency and import and export prices per kWh. A live price source is optional.

**You need:** at least one integration that reports power or energy, and your electricity
prices.

**Devices that appear:** Energy shows today's totals for electricity bought, produced and
sold, with net cost and the import price at the latest reading.

```toml
[energy]
enabled = true
currency = "EUR"
# price_source = "/prices/day-ahead"
default_import_rate = 0.30
default_export_rate = 0.08

[[energy.bindings]]
glob = "/meters/grid"
role = "grid_import"

[[energy.bindings]]
glob = "/solar/roof/**"
role = "solar"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `owned_prefix` | `"/energy"` | The summary appears at `/energy/summary` by default. An explicit prefix keeps your existing path. |
| `currency` | `"USD"` | Your currency code. |
| `utc_offset_minutes` | the home's time zone | A fixed offset in minutes. Leave it out to follow `[daemon] time_zone`, including daylight saving. |
| `default_import_rate`, `default_export_rate` | `0.15`, `0.05` | Price per kWh bought and sold when no dated price applies. |
| `price_source` | none | Exact path of the Thing that publishes your prices. Wildcards are not accepted. |
| `bindings` | none | Which readings are what: `role` is `grid_import`, `grid_export`, `grid_net`, `solar`, `battery_charge`, `battery_discharge`, `battery_net` or `ev_charger`. |

Totals restart at local midnight, even with no new readings. The hub saves changed totals,
meter baselines and prices together every 30 seconds in `energy.json` in the data folder.
After a restart a cumulative meter covers the gap since the last save. Energy spreads each
increment evenly over the time between readings and counts only today's share. When the same
meter reports both watts and a counter, the counter takes precedence.

**Dated prices:** A plugin can declare `spot = ["energy_price"]` under `[profiles]`. Its
`decodeState` can return the following object to publish one `energy_price@1` interval:

```json
{"energy_price":{"start":"2026-01-15T10:00:00Z","end":"2026-01-15T10:15:00Z",
 "currency":"EUR","import_price_per_kwh":-0.05,"export_price_per_kwh":0.01}}
```

Use timestamps with an offset. The start is included and the end is excluded. Give the
final price including fees and taxes in currency units per kWh, not cents or per MWh.
Both rates can be negative. Publish non-overlapping intervals before the readings they
price. Energy keeps up to 512 intervals and uses the configured tariff for gaps or a
different currency. Later prices do not revise costs already counted.

### Power estimates

`[powercalc]`. Estimates the power use of devices that cannot measure it, like a lamp without a
smart plug, from whether they are on and how bright.

**Add it:** in the configuration file, as below. Power estimates need a model for each device.

**You need:** the device to estimate and its wattage.

**Devices that appear:** an estimated power and energy reading per device.

```toml
[powercalc]
enabled = true

[[powercalc.devices]]
key = "hallway-lamp"
name = "Hallway lamp"
source_path = "/hue/rooms/hallway/lamp"
model = { kind = "fixed", on_watts = 9.0, standby_watts = 0.4 }
```

| Setting | Default | What it does |
| --- | --- | --- |
| `devices.key` | none | A short name for the estimate. |
| `devices.source_path` | none | The device's full name in the hub. |
| `devices.model` | none | `kind = "fixed"` with `on_watts` and `standby_watts`, or `kind = "linear"` for dimmers. |

### Battery backup (UPS)

`[ups]`. Reads uninterruptible power supplies through a Network UPS Tools server. It only reads.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Battery backup
(UPS)**. It asks for each Network UPS Tools server's address and port. Select **Add another
device** for each one after the first. The configuration file below is the alternative.

**You need:** Network UPS Tools running with your UPS, and its address.

**Devices that appear:** each UPS with its status (on mains or on battery), battery level and
power.

```toml
[ups]
enabled = true
targets = ["192.168.1.50:3493"]
allowed_cidrs = ["192.168.1.50/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `targets` | none | Network UPS Tools servers, as `"address:port"`. |
| `poll_interval_secs` | built in | How often to read. |

## Security and cameras

### Alarm panel

`[alarm]`. A security alarm run by the hub: it watches your door, window and motion sensors and
sounds sirens when it is armed and something opens.

**Add it:** in **Settings > Integrations > Alarm panel**, add users and sensors, then choose
which actions require a PIN, the entry and exit delays, and the lockout after failed attempts.
The hub saves PINs in the vault. To connect sirens or notification targets, use the file below.

**You need:** at least one sensor or user. For each action that requires a PIN, give at least
one user permission to perform it.

**Devices that appear:** an alarm panel with Away, Home, Night and Disarmed, exit and entry
delays, and a keypad in the app. Turn on **Require PIN to disarm** to protect disarming.

```toml
[alarm]
enabled = true

[[alarm.sensors]]
path = "/zigbee/front-door-sensor/contact"
name = "Front door"
kind = "contact"
zone = "perimeter"

[[alarm.users]]
slot_id = "1"
name = "Sam"
pin_secret_handle = "secret://alarm-pin-sam"

[alarm.delays]
exit_secs = 60
entry_secs = 30
```

```sh
wrathd vault seal-secret --adapter /adapters/alarm --name alarm-pin-sam --kind password --allowed-host 127.0.0.1
```

| Setting | Default | What it does |
| --- | --- | --- |
| `sensors` | none | Each sensor's full name in the hub, its `kind` (`contact`, `motion`, `occupancy`, `smoke`, `leak` or `co`) and `zone` (`perimeter`, `interior` or `twenty_four_hour_safety`). |
| `users` | none | Code slots `"1"` to `"32"`, each with a PIN from the vault and what it may do. |
| `delays` | built in | `exit_secs` and `entry_secs`. |
| `siren_targets` | none | Switches turned on when the alarm goes off. |
| `notify_targets` | none | Notification channels told when the alarm goes off. |

### Cameras

`[camera]`. Connects to the ONVIF cameras on your home network for live view, motion and person
alerts and pan and tilt. One entry per camera, as many as you have.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Cameras**. It
asks for each camera's name, address, port, user name and password. Select **Add another
device** for each one after the first. The configuration file below is the alternative.

**You need:** each camera's ONVIF address, and the media proxy (`wrath-media-proxy`, built from
this repository) running on the same machine as the hub to carry the video.

**Devices that appear:** each camera with its picture, motion and detections, and pan and tilt
if it has them.

Each camera works on its own. A camera that is off, or refuses its password, shows as offline
and the integration says "1 of 2 devices is not answering" with the reason; the other cameras
keep working, and the hub keeps trying it. Removing a camera from the list removes its device
and leaves the others running. A camera's password is kept for that camera only and is only
ever sent to that camera's own address.

```toml
[camera]
enabled = true

[[camera.cameras]]
path = "/cameras/porch"
source_id = "porch"
proxy_base = "http://127.0.0.1:8081"
device_service_url = "http://192.168.1.80/onvif/device_service"
allowed_cidrs = ["127.0.0.1/32", "192.168.1.80/32"]

[[camera.cameras]]
name = "camera-garden"
path = "/cameras/garden"
source_id = "garden"
proxy_base = "http://127.0.0.1:8081"
device_service_url = "http://192.168.1.81/onvif/device_service"
allowed_cidrs = ["127.0.0.1/32", "192.168.1.81/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `name` | none | The name the hub knows the camera by. One camera may leave it out, as a single camera always could; each other camera needs its own, like `camera-garden`. |
| `path`, `source_id` | none | Where the camera appears in the hub, and its name for the media proxy. Each camera has its own. |
| `device_service_url` | none | The camera's ONVIF address. Use `https://` when it has a password. |
| `username`, `password` | none | Camera sign-in. The password is `"${VARIABLE}"`, and `secret_handle` must be set with it. |
| `proxy_base` | none | The media proxy's address on this machine. |
| `allowed_cidrs` | none | The addresses this camera may be reached on: the media proxy's and the camera's own. |

### Frigate cameras

`[frigate]`. Reads motion, people, cars and doorbell presses from a Frigate video recorder or from
Reolink cameras on your home network. One entry per recorder or camera. It only reads.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Frigate
cameras**. It asks for each source's name, address and type, and a user name and password for
Reolink. Select **Add another device** for each one after the first. The configuration file below
is the alternative.

**You need:** the Frigate server's or camera's address. Reolink needs a password, saved in the
vault.

**Devices that appear:** each camera with motion, what it detected, doorbell presses and
whether it is online. Each recorder or camera you add is listed from the moment it is added,
before it answers, as a device that says whether it answers; its cameras follow when it does. One
that answers but not as the type chosen says so on the integration's status line.

```toml
[frigate]
enabled = true

[[frigate.sources]]
name = "nvr"
owned_prefix = "/frigate/nvr"
backend = "frigate"
host = "192.168.1.96"
allowed_cidrs = ["192.168.1.96/32"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `backend` | `"frigate"` | `"frigate"` or `"reolink"`. |
| `host` | none | The server's or camera's address. |
| `camera_allowlist` | all | Only these cameras. |
| `secret_handle` | none | The sign-in from the vault. |

### UniFi

`[unifi]`. Reads a UniFi console on your home network: who is home from the Wi-Fi client list, and
motion, people and doorbell presses from UniFi Protect cameras. It only reads.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **UniFi**. It asks
for the console's address and an API key. The configuration file below is the alternative.

**You need:** the console's address and an API key created on the console, saved in the vault.

**Devices that appear:** a presence reading per person you track, and each Protect camera and
doorbell.

```toml
[unifi]
enabled = true
console_host = "192.168.1.1"
secret_handle = "secret://unifi_key"
allowed_cidrs = ["192.168.1.1/32"]

[[unifi.tracked_clients]]
mac = "AA:BB:CC:DD:EE:02"
person = "sam"
```

```sh
wrathd vault seal-secret --adapter /adapters/unifi --name unifi_key --kind api-key --allowed-host 192.168.1.1
```

| Setting | Default | What it does |
| --- | --- | --- |
| `console_host` | none | The console's address. |
| `secret_handle` | none | The API key from the vault. Required. |
| `tracked_clients` | none | Phones to track, by hardware address, and whose they are. |
| `network`, `protect` | `true`, `true` | Turn either part off. |

## Media

### Sonos

`[sonos]`. Controls Sonos speakers on your home network.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Sonos**. It asks
for each speaker's address and speaker ID. Select **Add another device** for each one after the
first. The configuration file below is the alternative.

**You need:** each speaker's address and its ID, which starts with `RINCON_` and is shown in the
Sonos app under the speaker's details.

**Devices that appear:** each speaker as a media player: play, pause, volume, what is playing,
and announcements.

```toml
[sonos]
enabled = true
allowed_cidrs = ["192.168.1.0/24"]

[[sonos.speakers]]
id = "RINCON_000E58000001"
host = "192.168.1.90"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `speakers` | none | Each speaker's `id` and `host`. |
| `subscribe_events` | `false` | Get changes as they happen instead of every `poll_interval_secs`. |
| `poll_interval_secs` | `30` | How often to read the speakers. |

### Apple TV

`[appletv]`. Controls Apple TVs and AirPlay 2 devices on your home network.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Apple TV**. It
asks for each Apple TV's name and address. Select **Add another device** for each one after the
first. The configuration file below is the alternative.

**You need:** each device's address.

**Devices that appear:** each Apple TV as a media player with play, pause and what is playing,
and a remote.

```toml
[appletv]
enabled = true
allowed_cidrs = ["192.168.1.92/32"]

[[appletv.devices]]
id = "living-room-tv"
host = "192.168.1.92"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `devices` | none | Each device's `id` (a short name) and `host`. |
| `devices.secret_handle` | none | The pairing from the vault, for controls that need it. |

### Google Cast

`[cast]`. Controls Chromecasts and Google Nest speakers and displays on your home network.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Google Cast**. It
asks for each device's name and address. Select **Add another device** for each one after the
first. The configuration file below is the alternative.

**You need:** each device's address.

**Devices that appear:** each device as a media player with play, pause, volume and
announcements.

```toml
[cast]
enabled = true
allowed_cidrs = ["192.168.1.93/32"]

[[cast.receivers]]
id = "kitchen-speaker"
host = "192.168.1.93"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `receivers` | none | Each device's `id` (a short name) and `host`. |

### Smart TVs

`[tv]`. Controls LG webOS, Samsung Tizen, Sony Bravia, Hisense Vidaa and Roku televisions on
your home network, and turns them on with Wake-on-LAN.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Smart TVs**. It
asks for each TV's name, address and brand, the pre-shared key for Sony, and the certificates of
a Hisense TV that needs them. Select **Add another device** for each one after the first. The
configuration file below is the alternative.

**You need:** each TV's address and brand. LG and Samsung TVs ask you to accept the hub on the TV
screen the first time; Sony needs a pre-shared key. A Hisense TV running Vidaa is paired with a
four-digit code it shows on its screen; [Hisense TVs](#hisense-tvs) below has the steps.

**Devices that appear:** each TV as a media player with power, volume, input and playback, once
it has answered. A TV that does not answer is not listed, and Smart TVs shows as not working.

```toml
[tv]
enabled = true
allowed_cidrs = ["192.168.1.94/32"]

[[tv.televisions]]
id = "living-room"
dialect = "roku"
host = "192.168.1.94"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `dialect` | none | `"webos"`, `"tizen"`, `"bravia"`, `"roku"` or `"vidaa"`. |
| `host` | none | The TV's address. |
| `mac` | none | The TV's hardware address, to turn it on. |
| `secret_handle` | none | The TV's pairing key from the vault. For a Hisense TV, where the hub keeps its pairing. |
| `secure` | `false` | Reach the TV over its encrypted port. A Hisense TV then needs `tls_secret_handle`. |
| `tls_secret_handle` | none | Only for a Hisense TV: the vault secret with the TV's certificate and, if your model needs them, your client certificate and key. |

#### Hisense TVs

A Hisense TV running Vidaa is controlled over the small message server it runs on port 36669:
power off, volume, inputs, apps and remote keys, and it reports its power state, volume and
input. To turn it on, give it a `mac` so the hub can send a Wake-on-LAN packet. Support for
these TVs has so far been tested only against a simulated TV.

Add it to the televisions of the `[tv]` section, and list its address in `allowed_cidrs`:

```toml
[[tv.televisions]]
id = "den"
dialect = "vidaa"
host = "192.168.1.94"
secure = true
secret_handle = "secret://tv-den-pairing"
tls_secret_handle = "secret://tv-den-tls"
```

`secret_handle` names where the hub keeps what the TV issues when it is paired. You do not save
anything there yourself, and a TV added from the app gets one automatically. Leave out `secure`
and `tls_secret_handle` for an older TV that does not encrypt the connection.

**Pair it once.** Ask the TV to show its code, then answer with the four digits on its screen:

```sh
wrath dev request --path /tv/tvs/den --schema tv.request@1 --payload '{"action":"pair"}'
wrath dev request --path /tv/tvs/den --schema tv.request@1 --payload '{"action":"pair","code":"1234"}'
```

A wrong code is refused and nothing is kept; ask for a new code and try again. Until the TV is
paired the hub tells you nothing about its state.

**TVs that need an encrypted connection.** Many models only accept TLS, and newer ones also ask
the remote control for a client certificate. The hub connects only to the certificate you saved
for the TV, and Wrath does not ship a client certificate: if your model asks for one, you need
your own. Save the TV's certificate once:

```sh
openssl s_client -connect 192.168.1.94:36669 </dev/null 2>/dev/null \
  | openssl x509 -outform PEM > hisense-tv.pem
```

Put it in a JSON document, with the client certificate and key if your model needs them, and
save that document in the vault:

```json
{
  "server_cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "client_cert_pem": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "client_key_pem": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"
}
```

```sh
wrathd vault seal-secret --adapter /adapters/tv --name tv-den-tls \
  --kind api-key --allowed-host 192.168.1.94
```

### Media players

`[media]`. Controls a media server or player that offers a simple web control interface.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Media players**.
It asks for the server's address, and its port and access token if it needs them. The
configuration file below is the alternative.

**You need:** the server's address, and its password if it has one.

**Devices that appear:** each player you list, with play, pause, volume and what is playing.

```toml
[media]
enabled = true
base_url = "http://192.168.1.70:8080"
allowed_cidrs = ["192.168.1.70/32"]
initial_players = ["living-room"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `base_url` | none | The server's address. |
| `initial_players` | none | The players to show. |
| `secret_handle` | none | The password from the vault. |

## People and presence

### Presence

`[presence]`. Works out who is home from phone locations and other presence readings.

**Add it:** in **Settings > Integrations > Presence**, add people and places. With UniFi,
enter one phone's Wi-Fi MAC address per person to track it on your network. For signed
location updates, enter the hub's local listening address and a key of at least 32 bytes
per phone. The hub saves each key in the vault.

**You need:** the people to track and your home's location. Phones can report their location
to the hub through a signed web address (`webhook_bind` and one secret per person).

**Devices that appear:** home or away for each person, and whether anyone is home.

```toml
[presence]
enabled = true
people = ["sam"]

[[presence.zones]]
name = "home"
lat = 52.37
lon = 4.90
radius_m = 150.0
```

| Setting | Default | What it does |
| --- | --- | --- |
| `people` | none | Short names for the people to track. |
| `zones` | none | Places with a `name`, `lat`, `lon` and `radius_m`. |
| `webhook_bind` | none | Where the hub listens for phone reports, like `"0.0.0.0:8799"`. |
| `webhook_secrets` | none | One key per person, like `sam = "${WRATH_SAM_SECRET}"` or `sam = "secret://phone-key"`. Needed with `webhook_bind`. |
| `wifi_macs` | none | One UniFi client per person, like `sam = "00:11:22:33:44:55"`. |

### Room presence

`[room_presence]`. Works out which room a phone or tag is in from Bluetooth signal strength
measured by scanners in each room.

**Add it:** in the configuration file, as below. Room presence needs each Bluetooth scanner placed
and measured in its room.

**You need:** a Bluetooth scanner in each room that reports to the hub (see
[Bluetooth sensors](#bluetooth-sensors)) and the Bluetooth address of each device to track.

**Devices that appear:** the current room for each tracked device, and occupancy per room.

```toml
[room_presence]
enabled = true

[[room_presence.scanners]]
id = "kitchen-scanner"
room = "kitchen"

[[room_presence.devices]]
id = "sams-phone"
address = "AA:BB:CC:DD:EE:01"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `scanners` | none | Each scanner's `id` and the `room` it covers. |
| `devices` | none | Each device's `id` and Bluetooth `address`. |
| `dwell_secs` | built in | How long a device must stay closer to a new room before it moves. |

### Bluetooth sensors

`[ble]`. Reads Bluetooth thermometers and sensors that broadcast their readings: BTHome,
RuuviTag, SwitchBot and Xiaomi. It never connects to them.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Bluetooth
sensors**. It asks for nothing. The configuration file below is the alternative.

**You need:** a source of Bluetooth readings. The hub reads them from other integrations, such as
an ESPHome Bluetooth proxy.

**Devices that appear:** temperature, humidity, pressure, light, contact, motion, CO2, battery
and button readings.

```toml
[ble]
enabled = true
```

## Outdoors and appliances

### Irrigation

`[irrigation]`. Controls OpenSprinkler irrigation controllers on your home network. One entry per
controller.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Irrigation**. It
asks for each controller's name, address and password. Select **Add another device** for each one
after the first. The configuration file below is the alternative.

**You need:** the controller's address and its password, saved in the vault.

**Devices that appear:** a valve per zone, with run and stop, and the controller's rain delay.
Every run has a maximum time.

```toml
[irrigation]
enabled = true

[[irrigation.controllers]]
name = "garden"
owned_prefix = "/irrigation/garden"
host = "192.168.1.99"
secret_handle = "secret://opensprinkler_password"
allowed_cidrs = ["192.168.1.99/32"]
```

Save the controller's password as the controller, `/adapters/garden` here:

```sh
wrathd vault seal-secret --adapter /adapters/garden --name opensprinkler_password --kind password --allowed-host 192.168.1.99
```

| Setting | Default | What it does |
| --- | --- | --- |
| `host` | none | The controller's address. |
| `secret_handle` | none | The controller's password from the vault. |
| `max_run_secs` | built in | The longest a zone may run. |
| `default_run_secs` | built in | How long a zone runs when no time is given. |

### Robot vacuums

`[vacuum]`. Controls robot vacuums running Valetudo on your home network. One entry per robot.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Robot vacuums**.
It asks for each robot's name and address. Select **Add another device** for each one after the
first. The configuration file below is the alternative.

**You need:** the robot's address.

**Devices that appear:** the vacuum with start, pause, return to dock, and battery.

```toml
[vacuum]
enabled = true

[[vacuum.robots]]
name = "downstairs"
owned_prefix = "/vacuum/downstairs"
device_base_url = "http://192.168.1.100"
allowed_cidrs = ["192.168.1.100/32"]
```

### Bambu Lab printers

`[bambu]`. Reads and controls Bambu Lab 3D printers in LAN mode. One entry per printer.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Bambu Lab
printers**. It asks for each printer's name, address, serial number and access code. Select **Add
another device** for each one after the first. The configuration file below is the alternative.

**You need:** the printer's address, serial number and LAN access code (on the printer's screen
under network settings), saved in the vault.

**Devices that appear:** the printer with job progress, temperatures, the chamber light and
pause, resume and stop.

```toml
[bambu]
enabled = true

[[bambu.printers]]
name = "workshop-printer"
owned_prefix = "/bambu/workshop"
host = "192.168.1.103"
serial = "01S00A000000000"
access_code_handle = "secret://bambu_access_code"
tls_insecure = true
allowed_cidrs = ["192.168.1.103/32"]
```

Save the printer's access code as the printer, `/adapters/workshop-printer` here:

```sh
wrathd vault seal-secret --adapter /adapters/workshop-printer --name bambu_access_code --kind password --allowed-host 192.168.1.103
```

| Setting | Default | What it does |
| --- | --- | --- |
| `serial` | none | The printer's serial number. |
| `access_code_handle` | none | The LAN access code from the vault. Required. |
| `pinned_ca_pem_path` | none | The printer's certificate file. Without it, set `tls_insecure = true`. |

### Weather

`[weather]`. Fetches the forecast for your location from Met.no, or from the US National Weather
Service. Needs internet access. Run in a real home.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Weather**. It
asks for your latitude and longitude. The configuration file below is the alternative.

**You need:** your latitude and longitude.

**Devices that appear:** one weather device with the current conditions and forecast.

```toml
[weather]
enabled = true
latitude = 52.37
longitude = 4.90
```

| Setting | Default | What it does |
| --- | --- | --- |
| `provider` | `"metno"` | `"metno"` or `"nws"`. |
| `latitude`, `longitude` | none | Your location. |
| `forecast_path` | none | For `"nws"`: your forecast address from weather.gov. |
| `poll_interval_secs` | `600` | How often to fetch, at least 60. |

### Sunrise and sunset

`[sun]`. Works out sunrise, sunset and the sun's position for your location. Needs no internet.
Run in a real home.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Sunrise and
sunset**. It asks for your latitude and longitude. The configuration file below is the
alternative.

**You need:** your latitude and longitude.

**Devices that appear:** one sun device that says whether the sun is up and when it next rises
and sets. Routines can start at sunrise or sunset.

```toml
[sun]
enabled = true
latitude = 52.37
longitude = 4.90
```

## Helpers and automation

### Helpers

`[helpers]`. Makes devices that exist only in the hub: on and off switches, numbers, choice
lists, counters and timers, groups of lights or switches that act as one, and meters that add up
or average other readings.

**Add it:** on and off switches with a form: in the app, **Settings > Integrations > Add an
integration**, then **Helpers**, or from the command line:

```sh
wrath integrations add helpers --set switches.1.name="Guest mode" --set switches.2.name="Porch light"
```

Each switch is kept at `/helpers/<name>`, like `/helpers/guest-mode`. Numbers, choice lists,
counters, timers, groups and meters go in the configuration file, as below. Switches added with
the form stay when you then write a `[helpers]` section: the hub uses them beside it, and a
group may name them as members (both have to be turned on: a `[helpers]` section with
`enabled = false` runs nothing). From then on the app and the `wrath` command no longer change
them. To change one, write it in the configuration file, which wins for a switch at the same
path. To remove one, delete it from `<data_dir>/integrations/helpers.toml` (or delete that
file), then restart the hub. `wrathd check` says how many there are and names the file.

**You need:** nothing.

**Devices that appear:** each helper you define.

```toml
[helpers]
enabled = true

[[helpers.input_booleans]]
path = "/helpers/guest-mode"
name = "Guest mode"
initial = false

[[helpers.input_numbers]]
path = "/helpers/volume"
name = "Volume"
min = 0.0
max = 100.0
step = 1.0
initial = 40.0

[[helpers.input_selects]]
path = "/helpers/house-mode"
name = "House mode"
options = ["home", "away", "night"]

[[helpers.counters]]
path = "/helpers/visits"
name = "Visits"
initial = 0
step = 1

[[helpers.timers]]
path = "/helpers/tea-timer"
name = "Tea timer"
duration_secs = 300

[[helpers.groups]]
path = "/helpers/porch-group"
name = "Porch group"
kind = "switch"

[[helpers.groups.members]]
path = "/helpers/guest-mode"
state_schema = "switch@1"

[[helpers.groups.members]]
path = "/helpers/porch-light"
state_schema = "switch@1"

[[helpers.proxies]]
path = "/helpers/porch-proxy"
name = "Porch proxy"
target = "/helpers/guest-mode"
traits = ["switch@1"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `input_booleans`, `input_numbers`, `input_selects` | none | Switches, numbers with `min`, `max` and `step`, and choice lists with `options`. |
| `counters`, `timers` | none | Counters with `step`, and timers with `duration_secs`. |
| `groups` | none | A `kind` (`light`, `switch` or `binary_sensor`) and its `members`, each a `path` and the `state_schema` it reports (`switch@1` for a switch). |
| `utility_meters`, `aggregates` | none | Daily, weekly or monthly totals, and sums or averages of other readings. |
| `proxies` | none | Virtual proxies that mirror a `target` device (with optional `fallback`, `traits`, `read_only`, and `transform` such as `{ kind = "invert" }` for boolean traits or `{ kind = "linear", scale = 1.0, offset = -0.5 }` for numeric sensors). |

Each helper's `path` must start with `/helpers/`.

### Schedules

`[scheduler]`. Runs actions on a weekly timetable, and tracks waste collection days.

**Add it:** in the configuration file, as below. Schedules are made of your own times and days.

**You need:** your time zone offset and the devices to act on.

**Devices that appear:** each schedule, with the current time block and the next change.

```toml
[scheduler]
enabled = true

[[scheduler.schedules]]
path = "/automation/porch-lights"
name = "Porch lights"
utc_offset = "+01:00"

[[scheduler.schedules.slots]]
id = "evening"
days = "mon-sun"
start = "18:00"
end = "23:00"

[[scheduler.schedules.slots.actions]]
target_path = "/hue/rooms/porch/lantern"
schema = "switch@1"
payload = { on = true }

[[scheduler.schedules.slots.end_actions]]
target_path = "/hue/rooms/porch/lantern"
schema = "switch@1"
payload = { on = false }
```

| Setting | Default | What it does |
| --- | --- | --- |
| `schedules.path` | none | Must start with `/automation/`. |
| `schedules.utc_offset` | none | Your offset from UTC, like `"+01:00"` or `"-05:00"`. |
| `schedules.slots` | none | Time blocks with `days` (like `"mon-fri"`), `start`, `end` and the `actions` to run. |
| `waste_schedules` | none | Collection days and reminders. |

### Calendar

`[calendar]`. Reads a calendar feed (an `.ics` address or CalDAV), so routines can follow your
calendar. It only reads.

**Add it:** in the app: **Settings > Integrations > Add an integration**, then **Calendar**. It
asks for the server's address, the calendar's address on that server, and an access token if it
needs one. The configuration file below is the alternative.

**You need:** the calendar's address, and its password if it has one, saved in the vault.

**Devices that appear:** one calendar with its upcoming events.

```toml
[calendar]
enabled = true
api_base_url = "https://calendar.example.com"
feed_path = "/family.ics"
allowed_hosts = ["calendar.example.com"]
```

| Setting | Default | What it does |
| --- | --- | --- |
| `api_base_url` | none | The calendar server's address. `http://` only for a server on your home network. |
| `feed_path` | `"/calendar.ics"` | The rest of the calendar's address. |
| `allowed_hosts` | none | The server's host name. For a server at home, use `allowed_cidrs` instead. |
| `secret_handle` | none | The calendar password from the vault. |

### Home health

`[health]`. Keeps track of what needs attention: batteries running low, devices that have gone
quiet, and devices not in any room.

**Add it:** in the configuration file, as below. Home health is part of the hub and has no form in
the app.

**You need:** nothing. Listing your batteries adds them to a shopping list.

**Devices that appear:** a battery summary and alerts, and a report of quiet devices.

```toml
[health]
enabled = true
low_battery_percent = 20.0

[[health.batteries]]
path = "/zigbee/front-door-sensor"
name = "Front door sensor"
battery_type = "CR2032"
quantity = 1
```

| Setting | Default | What it does |
| --- | --- | --- |
| `low_battery_percent` | built in | When a battery counts as low. |
| `stale_after_secs` | built in | How long a device may stay quiet. |
| `batteries` | none | Devices with their `battery_type` and `quantity`. |

### Voice control

`[voice]`. A voice pipeline that runs in your home: speech to text and text to speech through
servers on this machine, and a matcher that turns phrases into actions. This version includes no
microphone input, so nothing wakes it. The example shows the settings, turned off.

**Add it:** in the configuration file, as below. Voice control needs speech services and a list of
what it may control.

```toml
[voice]
enabled = false

[[voice.satellites]]
path = "/voice/satellites/kitchen"
room = "kitchen"
wake_word = "wrath"

[voice.stt]
endpoint = "http://127.0.0.1:9000/v1/transcribe"
allowed_cidrs = ["127.0.0.1/32"]

[voice.intent]
critical_policy = "refuse"

[[voice.intent.targets]]
path = "/hue/rooms/kitchen/pendants"
kind = "switch"
aliases = ["kitchen lights"]
request_schema = "switch@1"
safety = "standard"

[voice.tts]
endpoint = "http://127.0.0.1:9001/v1/synthesize"
allowed_cidrs = ["127.0.0.1/32"]
```

## Notifications and web

### Notifications

`[notify]`. Sends notifications to your phone through ntfy, Pushover or a signed web request.

**Add it:** in **Settings > Integrations > Notifications**, add a local ntfy server and topic
or a webhook URL and HMAC signing key. The first channel is the default. The hub saves keys
and optional ntfy tokens in the vault. Use HTTPS to protect messages and tokens in transit.

**You need:** a receiver on your home network. You can restrict delivery to smaller local
network ranges. For Pushover or a public ntfy server, use the configuration file.

**Devices that appear:** a notification target per channel, for routines and the alarm.

```toml
[notify]
enabled = true
default_channel = "phones"
allowed_cidrs = ["192.168.1.25/32"]

[[notify.channels]]
name = "phones"
kind = "ntfy"
url = "http://192.168.1.25"
topic = "home-alerts"
```

| Setting | Default | What it does |
| --- | --- | --- |
| `channels` | none | Each channel's `name`, `kind` (`ntfy`, `pushover` or `webhook`), `url` and `topic`. |
| `channels.secret_handle` | none | The channel's password or token from the vault. |
| `default_channel` | `"default"` | Used when a message names no channel. |
| `allowed_cidrs`, `allowed_hosts` | none | Where messages may go. Set one of the two. |

Pushover is on the internet and needs its keys from the vault. With the current security rules
the hub refuses to start a channel that combines internet hosts with a saved key, so use a
local ntfy server instead.

### Webhooks and web polling

`[http]`. Brings readings in from anything that speaks plain web requests: it can fetch a JSON
address on a timer, and receive signed messages from other systems.

**Add it:** in the configuration file, as below. Webhooks and web polling are built from your own
rules for each address.

**You need:** the address to read, and which fields of its answer you want.

**Devices that appear:** one device per address or webhook, with the fields you map.

```toml
[http]
enabled = true
allowed_cidrs = ["192.168.1.0/24"]

[[http.poll_targets]]
name = "rain-gauge"
url = "http://192.168.1.60/status.json"
thing_path = "/garden/rain-gauge"
every_n_ticks = 5

[http.poll_targets.mapping]
schema = "rain@1"
fields = { millimetres = "/rain/today" }
```

| Setting | Default | What it does |
| --- | --- | --- |
| `poll_targets` | none | Addresses to read: `url`, where the reading appears, and how often in minutes (`every_n_ticks`). |
| `webhooks` | none | Messages to receive at `POST /webhooks/<route_id>`, each with a `"${VARIABLE}"` `secret`. |
| `bind_addr` | none | Where the hub listens for webhooks. |
| `mapping.fields` | none | Which fields to keep: output name and where it is in the answer. |

Readings from outside systems are marked as untrusted, so they can never unlock a door or open
the garage by themselves.
