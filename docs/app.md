# The app

Wrath has one app that runs in two places:

- **In a web browser**, served by the hub at `http://127.0.0.1:8787` (or the hub's address on
  your network). Works on a computer, phone or tablet.
- **On macOS**, as `Wrath.app` in its own window. See [The macOS app](#the-macos-app) below.

Both look and behave the same. The button beside the Wrath name switches between light and
dark, and the app remembers your choice.

## Connecting

The web app connects to the hub it was loaded from. The first time, open the link from
`wrathd token`; the browser then remembers the token.

The macOS app opens on the Connect screen. Enter the hub's address (it suggests
`http://127.0.0.1:8787`) and paste the access token. It saves both in your user settings
folder, readable only by you.

**Explore a demo home** opens a set of sample devices with no hub at all. A **Demo** tag stays
in the header while you look around. Nothing you do there reaches a real device.

## Home

Your rooms and their devices. Each row shows the device's state in words ("On, 55%", "Locked",
"No data" when the hub has not heard from it, "Not answering since 6:12 PM" when its
integration cannot reach it) and the controls that fit it: a switch, a slider, a thermostat's
range, a lock's button. A device that is not answering offers no controls until it answers.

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

- **Integrations** lists every integration with its state (**Connected**, **Partly working**, or
  **Not working** with the reason). **Add an integration** and **Found on your network** add new
  ones; select one to change its settings, turn it off or remove it. See
  [Add your first devices](adding-devices.md#add-one-from-the-app) and
  [Troubleshooting](troubleshooting.md#what-the-integration-states-mean).
- **General** has the temperature unit (°F by default, or °C), saved on this device.
- **About** shows which hub you are connected to.
- **Developer** shows technical details for people writing their own tools.

![Settings, Integrations, with sample integrations](images/settings-integrations-dark.png)

*Settings, Integrations, with sample integrations.*

## When the hub is offline

If the app loses the hub, it says so, dims the controls so nothing is sent by mistake, and
offers **Retry**.

## The macOS app

On Apple Silicon Macs, install the signed and notarized `Wrath.app` with the installer:

```sh
curl -fsSL https://raw.githubusercontent.com/anomalyco/wrath/dev/install | bash -s -- --app
```

The installer verifies the download's size and SHA-256 checksum and places `Wrath.app` in
`/Applications` (falling back to `~/Applications` if `/Applications` is not writable; set
`WRATH_APP_DIR` to choose another folder).

To build `Wrath.app` from source on a Mac with the Xcode command line tools and Rust:

```sh
apps/wrath-ui/macos/bundle.sh
open apps/wrath-ui/target/macos/Wrath.app
```

The first build takes a few minutes. To put the app somewhere else, name a folder:
`apps/wrath-ui/macos/bundle.sh ~/Applications`. A local source build is signed only for the Mac
that built it and is not notarized.

The app saves the hub's address and access token in your user settings folder, readable only by
you. The app itself holds no address or token, so you can upgrade, rebuild, or replace it and stay
signed in.
