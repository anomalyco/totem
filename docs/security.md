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
hub speaks plain HTTP, so do this only on a network you trust. `totemd check` and the message
the hub prints when it starts both say so whenever `bind_addr` is not `127.0.0.1`.

## Which names the hub answers to

A web page you visit cannot normally talk to your hub, but it can try a trick called DNS
rebinding: it points a name it owns at your hub's address, and your browser then treats the hub
as part of that page. The browser still sends the page's own name with every request, so the
hub refuses any request for a name it does not know. It answers to:

- `localhost` and names ending in `.localhost`, which browsers keep on your own computer;
- an address written as numbers, such as `127.0.0.1` or `192.168.1.20` (nobody can point an
  address at your hub);
- the names you list in `allowed_hosts` under `[daemon]`, such as `totem.home.arpa`.

If you open the hub by a name, for example one your router gives it or one in front of a
reverse proxy, add that name:

```toml
[daemon]
allowed_hosts = ["totem.home.arpa"]
```

A refused request gets a short answer that names the name and says where to add it.

The hub also refuses any change (adding a room, turning on a light) sent by a page from another
website, even one that somehow had a token, and never tells a browser that another website may
read its answers.

## What every answer carries

- **No framing.** Another website cannot show the hub's app inside its own page to trick you
  into clicking its buttons (`X-Frame-Options: DENY` and `frame-ancestors 'none'`).
- **A content security policy.** The app's page may run only the app's own files and the
  short scripts in its own page, and may connect only to the hub.
- **No sniffing and no referrer.** Files are used only as what they say they are, and links you
  follow from the app do not tell the other site your hub's address.
- **No caching of your data.** Answers from the API are not stored by the browser. The app's
  `index.html` is checked for a new version on every visit.

## Slow, stuck and oversized requests

One client cannot hold up the others. The hub serves at most 512 connections at once and
answers more with "too many connections"; it closes a connection whose request has not arrived
within 30 seconds, and drops one that stops reading what the hub sends, including a live event
stream, after 60 seconds. Requests with headers over 32 KiB, an address over 8 KiB or a body
over 1 MiB are refused with a plain message.

## The access token

The access token is the key to your home: whoever has it can do anything the app can do. The hub
creates it on first start in `<data_dir>/access-token`, readable only by the hub's user, and keeps
it across restarts.

- `totemd token` prints it and a sign-in link. Treat the link like the token. The token is
  after the `#` in the link, a part browsers never send to the hub or any other server, and the
  app removes it from the address bar as soon as it starts. The hub never accepts a token in
  the address itself (after a `?`), so it cannot end up in a log.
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
/principals/alex` takes it away, including every token already handed out. To give the same id
access again, mint it again: it gets a new token, and the old one stays refused.

| Role | What it may do |
| --- | --- |
| `admin` | Everything, like your own token: every device, routines and scenes, integrations, activity history, and answering approvals. |
| `family` | Control devices, see routines and scenes, and activate a scene. Locks, garage doors, covers (blinds and shades included, whichever integration reports them), valves and the alarm need your approval first. Cannot answer approvals, not even their own. Cannot read the vault. |
| `guest` | See devices and use a short list of everyday controls. Never sees or uses locks, garage doors, covers, valves, the alarm or 3D printers, also those added after the token was made. |
| `agent` | For assistants and scripts: lights, switches, climate, fans, media, scenes, and the numbers, choices, counters and timers that live in the hub, at most 30 actions a minute in all, and seeing routines. Never locks, garage doors, covers, valves or the alarm. Can never answer an approval. |

A token keeps its role's access as described here, also when it was made by an older version of
the hub.

The 30 actions a minute are one count for everything an assistant changes, whatever the kind of
device: turning something on or off, setting brightness, a toggle, and activating a scene (which
counts once, plus once for each device it changes). Reading devices, routines and scenes is not
counted. The 31st action in a minute is refused with the number of seconds until the next one is
allowed: an action is allowed again a minute after the earliest of the last 30. Family members
and guests have no such count.

What a token may do directly it may do through the hub's conveniences, and nothing more. A
toggle, a scene and a routine run by hand are changed by the hub for the person who asked, with
that person's access: whoever may turn a device on and off may toggle it, a guest's toggle of a
valve is refused as their "on" would be, an assistant's toggle counts and is marked as the
assistant's own change, and a family member's toggle of a valve waits for your approval. A
scene does for each device exactly what its activator may do directly: an assistant's scene sets
the numbers, choices and counters in it and leaves out a lock, a family member's scene waits for
your approval for the lock, and the answer names what was left out and why. A guest sees no
scenes and activates none. A scene is saved from the devices in the hub at that moment, and one
that sets a device removed since says so and sets the rest. A routine that runs on its own
trigger acts for the hub, so its changes to the devices above wait for a person.

## Assistants and what they read

An assistant reads the home before it acts, and much of what it reads comes from outside the
hub: a device on your network, a calendar, a webhook. The hub marks everything that comes from
outside, and everything that follows from it. It never marks the assistant itself: reading the
devices, a refused change or a device that failed never stops the next change the assistant is
allowed to make, and no restart is needed. The same holds for every other token.

What keeps an assistant that was tricked by something it read away from what matters:

- An assistant never reaches a lock, garage door, cover, valve or the alarm, whatever it asks.
- Nothing an assistant asked for can allow an approval.
- A change the hub knows follows from something from outside is refused for an assistant, and
  stays marked through every routine and scene it sets off.
- An assistant's change sets off your routines as anyone's would. They run with the routine's
  own access and reach as far as they would for you, but stay marked as following from the
  assistant: a step that would change a lock, garage door, cover, valve or the alarm is refused,
  not held for an approval, and Activity shows the refusal and why. Run the routine yourself to
  make that change.

## Approvals

When someone with the `family` role, or a routine that runs on its own trigger, asks to unlock a door, open the garage, move a
cover, open a valve or change the alarm, the hub holds the request. `totem approvals` lists it,
and the app shows it at the top of Home with who asked and why. Nothing happens until you, or
someone with the `admin` role, choose **Allow** or **Deny**. The person who asked can never allow
it themselves. Unanswered requests expire.

Each request says who asked, which device, what would change (for example "Unlock") and, when a
routine or scene asked, its name. `totem approvals` and the app show when it expires.

- A change a routine or a scene asks for waits 5 minutes for an answer. When no one answers in
  time it expires and never happens: allowing it later does nothing, and the routine's last run
  says no one allowed it in time. A family member's own change from the app or `totem` waits as
  long as they chose to wait.
- An allowed request happens once, exactly as it was shown. A request that expired, was denied
  or was already answered can never be allowed, and nothing a hub restart left behind can be
  allowed: after a restart the change must be asked for again.
- Asking again for a change that is already waiting (a routine that runs twice, a scene activated
  twice) does not make a second request: the first one is the one to answer.
- A routine or scene does not ask for a change that would change nothing, such as locking a door
  that is already locked, but only when the device itself last reported that state and no other
  change to it is still on its way. Right after a door was unlocked, the hub may still hold
  "locked" until the lock has moved, so a lock asked for then is always asked.

A scene, a toggle or a routine run by hand that changes one of these devices is decided for the
person who asked: a family member's waits for your approval in the same way, a guest's or an
assistant's is refused, and yours and an admin's go straight to the device.

Apple Home is not a person, so the hub cannot tell who in the Home app asked. Every change it asks
for on a lock, garage door, valve or the alarm waits for your approval, Genie Aladdin Connect
garage doors included, whether they are named in the configuration or the hub found them in your
account later. Apple Home may show these doors and their state, and the hub gives it no grant
that moves one by itself. A door the hub finds later gets exactly the access a configured one has: you open it
directly, a family member asks first. See [Apple Home](apple-home.md#garage-doors-locks-and-the-alarm-from-the-home-app).

Your own actions, and an admin's, go straight to the device. In the app and with `totem`, your
own actions on locks, garage doors and the alarm ask you to confirm before they are sent: `totem`
asks at the terminal, and a script that sends them adds `--yes` (without it, nothing is sent). A
change to a lock, garage door, cover, valve or the alarm is always sent, also when the hub shows
it as done already: what the hub shows can be a moment old while the device is still moving, and
the device has the last word.

The home's activity, and `totem watch`, say who asked for each held change, who allowed or denied
it and when, or that no one answered in time.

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
