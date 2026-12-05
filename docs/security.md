# Security in plain words

## What listens where

| Port | What | Who can reach it by default |
| --- | --- | --- |
| 8787 (TCP) | The app, the web app and the API | This computer only (`127.0.0.1`). |
| 51826 (TCP) | Apple Home bridge | Off. When you turn it on, your home network. |
| 8790 (TCP) | Linked hubs | Off. When you turn it on, where you set `bind_addr`. |

Some integrations open their own port when you turn them on: webhooks (`[http] bind_addr`),
phone location reports (`[presence] webhook_bind`) and OCPP chargers (`[ev]`). Each listens only
where you tell it to.

The hub opens nothing to the internet: no port forwarding, no UPnP, no relay. To reach it from
outside your home, see [Remote access](remote-access.md).

To use the app from other devices in your home, set `bind_addr = "0.0.0.0:8787"`. Everyone on
your network can then reach the sign-in page, but nothing works without an access token. The
hub speaks plain HTTP, so do this only on a network you trust.

## The access token

The access token is the key to your home: whoever has it can do anything the app can do. The hub
creates it on first start in `<data_dir>/access-token`, readable only by the hub's user, and keeps
it across restarts.

- `totemd token` prints it and a sign-in link. Treat the link like the token.
- The web app keeps it in your browser's storage; the macOS app in a settings file readable only
  by you.
- If it leaks, delete the `access-token` file and restart the hub. It creates a new one, and
  every device you signed in with the old one must sign in again.

## Access for other people and apps

Give family members, guests and other apps their own token instead of yours:

```sh
totemd access mint --id /principals/alex --role family --name "Alex"
```

The token is shown once. `totemd access list` shows who has access; `totemd access revoke --id
/principals/alex` takes it away, including every token already handed out.

| Role | What it may do |
| --- | --- |
| `admin` | Everything, like your own token. |
| `family` | Control devices. Locks, garage doors, covers and the alarm need your approval first. Cannot read the vault. |
| `guest` | See devices and use a short list of everyday controls. Never locks, garage doors, covers or the alarm. |
| `agent` | For assistants and scripts: lights, switches, climate, fans, media and scenes, at most 30 actions a minute. Never locks, garage doors, covers or the alarm. |

## Approvals

When someone with the `family` role asks to unlock a door, open the garage, move a cover or change
the alarm, the hub holds the request and the app shows it at the top of Home with who asked and
why. Nothing happens until you choose **Allow** or **Deny**. Unanswered requests expire.

In the app, your own actions on locks, garage doors and the alarm ask you to confirm before they
are sent.

## The vault

Passwords and keys for your devices live in the vault, an encrypted file in the data folder.
They never go in the configuration file: the hub refuses to start if it finds one written there.

The vault is locked with a key. You choose how the hub gets it:

- **The key file (default).** The hub creates `<data_dir>/vault.key` on first start, readable only
  by the hub's user. Nothing to remember. Anyone who copies the whole data folder has both the
  vault and its key.
- **A passphrase.** Set `passphrase = "${TOTEM_VAULT_PASSPHRASE}"` under `[vault]` and provide it
  in the hub's environment. The key then never sits next to the vault on disk. Stronger, but the
  hub cannot start without it. Choose this before the first start.

Backups contain the vault and its key file, and are themselves locked with your backup
passphrase.

## Camera detections and doorbell rings

When a camera sees a person, a package, a vehicle or a pet, or someone presses a doorbell, the
hub passes it on as it happens: routines run, the app shows it and Apple Home rings. By default
the hub never keeps these in its history and never gives them to an assistant, whatever access
the assistant has. Motion and a camera's status are kept as usual; a UniFi Protect camera's
status includes the time of its last ring.

One setting decides this for the whole hub, for every integration that reports detections or
rings: Cameras, Frigate, Nest, UniFi Protect and HomeKit doorbells. To keep them in history:

```toml
[daemon]
keep_camera_events = true
```

Restart the hub to apply it. With it on, detections and rings are stored with the rest of the
history and an assistant with access to the camera can read them. The `ephemeral_analytics`
setting some camera integrations had is no longer read.

## Where integrations may connect

Each integration may contact only the addresses you list in its `allowed_cidrs` or
`allowed_hosts`. Device integrations accept only addresses on your home network. A password saved
for one integration is given only to that integration.

## The service install

The systemd unit runs the hub as its own `totem` user, with a read-only system, no access to home
folders or devices, and no extra privileges. The Docker image also runs the hub as an ordinary
user. See [Install as a service](install-systemd.md#the-service-is-locked-down).

## Reporting a problem

See [SECURITY.md](../SECURITY.md).
