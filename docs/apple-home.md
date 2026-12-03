# Apple Home

The hub can appear in Apple's Home app as a bridge, so you control your Totem devices from an
iPhone, iPad, Mac, Apple Watch or with Siri. It is off until you turn it on.

## Turn it on

Add this to your configuration file:

```toml
[homekit]
enabled = true
bind_addr = "0.0.0.0:51826"
bridge_name = "Totem"
scope = "/**"
```

- `bind_addr` must be `0.0.0.0` so your iPhone can reach the bridge. It uses port 51826.
- `scope` chooses which devices Apple Home sees. `"/**"` offers every device the bridge knows how
  to show. To offer only one integration's devices, name it, such as `"/hue/**"`. The default,
  `"/rooms/**"`, matches no devices from most integrations.

Run `totemd check`, then restart the hub.

## Pair

```sh
totemd homekit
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
sudo -u totem totemd homekit --config /etc/totem/totem.toml
```

## Requirements

- Your iPhone and the hub must be on the same network, and your network must pass Bonjour
  (mDNS) between them. Some guest Wi-Fi networks and mesh systems block it.
- A firewall on the hub's computer must allow TCP port 51826 and UDP port 5353.
- In Docker, the container needs the host's network. See
  [Install with Docker](install-docker.md#device-discovery-and-apple-home).

## The pairing file

The pairing lives in `<data_dir>/homekit-pairings.json`. Backups include it. If you delete it,
remove the bridge from the Home app and pair again.

## Other settings

| Setting | Default | What it does |
| --- | --- | --- |
| `bridge_name` | `"Totem"` | The name in the Home app. |
| `host_name` | `"totem-bridge"` | The bridge's name on your network. |
| `setup_code` | picked for you | Your own code instead, as `"${VARIABLE}"` or `"secret://<name>"`. Eight digits as `XXX-XX-XXX`; easy codes like `123-45-678` are refused. |
| `pairing_store_path` | `<data_dir>/homekit-pairings.json` | Where the pairing is kept. |
| `advertise_mdns` | `true` | Announce the bridge on your network. |

To control a HomeKit accessory from Totem instead, see
[HomeKit accessories](integrations.md#homekit-accessories).
