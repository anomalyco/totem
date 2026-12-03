# The app

Totem has one app that runs in two places:

- **In a web browser**, served by the hub at `http://127.0.0.1:8787` (or the hub's address on
  your network). Works on a computer, phone or tablet.
- **On macOS**, in its own window. Build it from the repository with
  `cd apps/totem-ui && cargo run --release`.

Both look and behave the same.

## Connecting

The web app connects to the hub it was loaded from. The first time, open the link from
`totemd token`; the browser then remembers the token.

The macOS app opens on the Connect screen. Enter the hub's address (it suggests
`http://127.0.0.1:8787`) and paste the access token. It saves both in your user settings
folder, readable only by you.

**Explore a demo home** opens a set of sample devices with no hub at all. A **Demo** tag stays
in the header while you look around. Nothing you do there reaches a real device.

## Home

Your rooms and their devices. Each row shows the device's state in words ("On, 55%", "Locked",
"No data" when the hub has not heard from it) and the controls that fit it: a switch, a
slider, a thermostat's range, a lock's button.

Locks, garage doors and the alarm ask you to confirm before they act.

![Home, in the demo home](images/home-dark.png)

*Home, in the demo home.*

When someone without full access asks to unlock a door or open the garage, a banner at the top
says who asked and why, with **Allow** and **Deny**. See
[Security in plain words](security.md#approvals).

## Activity

What happened, newest first: devices changing, routines running, approvals. Search and filter
by room.

## Routines

Routines and scenes on your hub. See [Routines and scenes](routines-and-scenes.md).

![Routines, in the demo home](images/routines-dark.png)

*Routines, in the demo home.*

## Settings

- **Integrations** lists every integration with its state: working, reconnecting with the
  reason, or turned off.
- **General** has the temperature unit (°C or °F), saved on this device.
- **About** shows which hub you are connected to.
- **Developer** shows technical details for people writing their own tools.

![Settings, Integrations, with sample integrations](images/settings-integrations-dark.png)

*Settings, Integrations, with sample integrations.*

## When the hub is offline

If the app loses the hub, it says so, dims the controls so nothing is sent by mistake, and
offers **Retry**.
