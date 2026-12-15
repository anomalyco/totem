# Apple Home

The hub can appear in Apple's Home app as a bridge, so you control your Wrath devices from an
iPhone, iPad, Mac, Apple Watch or with Siri. It is off until you turn it on.

## Turn it on from the app

1. Open **Settings > Integrations**, select **Add an integration**, then **Apple Home**.
2. Leave the two settings as they are unless you need to change them (see
   [Where the bridge listens](#where-the-bridge-listens)), then select **Add**.
3. The app shows the pairing code and a QR code. Continue with [Pair](#pair) in the Home app.

From a terminal, `wrath integrations add homekit` does the same, and
`wrath integrations apple-home` shows the code.

## Where the bridge listens

The bridge listens on TCP port 51826 on every network connection of the hub's computer
(`0.0.0.0`), so your iPhone, iPad and home hub can reach it. Everything after pairing is
encrypted, and the bridge shows or changes no device for anything that has not paired with the
code.

| Setting | Default | What it does |
| --- | --- | --- |
| **Port** (`port`) | `51826` | The TCP port. Choose another, like `51827`, when another program or a second hub on the same computer uses it. |
| **Listen on** (`listen_address`) | empty: every network connection | To use only one network connection, this computer's address on your home network, like `192.168.1.20`. |

```sh
wrath integrations change homekit --set port=51827
```

If the port is taken when you add Apple Home or the hub starts, `wrath integrations` shows
Apple Home as not working, with the reason, and the hub keeps trying.

To see the code again later, select **Apple Home** in **Settings > Integrations**, then **Show
pairing code**.

## Or turn it on in the configuration file

Add this to your configuration file:

```toml
[homekit]
enabled = true
bind_addr = "0.0.0.0:51826"
bridge_name = "Wrath"
scope = "/**"
```

- `bind_addr` is where the bridge listens: `0.0.0.0` (every network connection) or this
  computer's address on your home network, then the port. Your iPhone must be able to reach it.
- `scope` chooses which devices Apple Home sees. The default, `"/**"`, offers every device the
  bridge knows how to show, so you can leave it out. To offer only one integration's devices,
  name it, such as `"/hue/**"`.

Run `wrathd check`, then restart the hub.

## Garage doors, locks and the alarm from the Home app

By default, Apple Home waits for your approval in Wrath to operate locks, garage doors, valves
and alarms. This includes [Genie Aladdin Connect](integrations.md#genie-aladdin-connect) doors
the hub finds later. To skip this second approval, turn on **Allow direct control** in Apple
Home settings in Wrath or set `allow_critical_control = true` under `[homekit]`. Everyone who
can control those devices in Apple Home can then operate them directly.

The Home app cannot show that a change is waiting for your approval, and a garage door can take
up to a minute to finish moving and report it. So the bridge gives these changes more time than
a light gets: each one waits up to 90 seconds in all, for your answer and then for the device.

- The bridge answers the Home app within 60 seconds. When the change is not done by then, the
  Home app shows that it did not finish. It never shows a change as done before the device
  reports it.
- If approval is required, the change keeps waiting in Wrath until its 90 seconds are up.
  Approve it and the device moves. The Home app shows the new state when the device reports
  it. Deny it, or let it expire, and nothing happens.
- When you deny it, the Home app shows that it was not allowed.
- When a garage door was told to move but did not report that it finished in time, the Home app
  shows that the change did not finish. The door may still be moving: check it before you try
  again.

## Pair

The app shows the code when you add Apple Home. From a terminal on the hub's computer:

```sh
wrathd homekit
```

```text
Apple Home pairing code: 482-19-637

  (a QR code)

In the Home app, tap Add Accessory, then scan the code or type the numbers.
```

The hub picks a strong code the first time and keeps it. In the Home app, tap **+**, then
**Add Accessory**, and scan the QR code from your terminal, or choose to enter the code and type
the numbers. The Home app warns that the bridge is not certified; continue.

With the service install, run it as the hub's user:

```sh
sudo -u wrath wrathd homekit --config /etc/wrath/wrath.toml
```

## Requirements

- Your iPhone and the hub must be on the same network, and your network must pass Bonjour
  (mDNS) between them. Some guest Wi-Fi networks and mesh systems block it.
- A firewall on the hub's computer must allow the bridge's TCP port (51826 unless you chose
  another) and UDP port 5353.
- In Docker, the container needs the host's network. See
  [Install with Docker](install-docker.md#device-discovery-and-apple-home).

## What the Home app shows

Each device appears with the name you see in Wrath: the name you gave it, or else its own.
Rename a device in Wrath and the bridge tells the Home app that its devices changed, so you do
not need to pair again. The maker and model are the ones the
device's integration reports; when it reports none, the maker is Wrath and the model is the kind
of device, such as Light or Garage door. Each device has a short serial number that stays the
same.

Apple Home has no way for a bridge to say which room a device is in, so choose rooms in the Home
app. Moving a device to another room in Wrath does not move it there.

## Wrong codes

Until the hub is paired, anyone on your network can try codes. After three wrong codes the
bridge makes each next try wait, starting at 5 seconds and doubling up to an hour. After 100
wrong codes it stops accepting new pairings for good: waiting or restarting the hub does not
change that. `wrath integrations` then shows it under Apple Home.

To start again, remove Apple Home and add it again. This picks a new code:

```sh
wrath integrations remove homekit --yes
wrath integrations add homekit
wrath integrations apple-home
```

## The pairing file

The pairing lives in `<data_dir>/homekit-pairings.json`. Backups include it. If you delete it,
remove the bridge from the Home app and pair again. If the file is damaged, the hub says so and
leaves it alone: delete it, restart the hub, then remove the bridge from the Home app and pair
again.

`wrathd homekit` shows the code only while Apple Home is added and on. It creates nothing
otherwise.

## Other settings

| Setting | Default | What it does |
| --- | --- | --- |
| `bridge_name` | `"Wrath"` | The name in the Home app. |
| `host_name` | `"wrath-bridge"` | The bridge's name on your network. |
| `setup_code` | picked for you | Your own code instead, as `"${VARIABLE}"` or `"secret://<name>"`. Eight digits as `XXX-XX-XXX`; easy codes like `123-45-678` are refused. |
| `pairing_store_path` | `<data_dir>/homekit-pairings.json` | Where the pairing is kept. |
| `advertise_mdns` | `true` | Announce the bridge on your network. |

To control a HomeKit accessory from Wrath instead, see
[HomeKit accessories](integrations.md#homekit-accessories).
