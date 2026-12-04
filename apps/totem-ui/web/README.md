# Totem web app

The same app as the desktop build, compiled to WebAssembly and drawn on a canvas.

## Build

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked   # must match Cargo.lock
apps/totem-ui/web/build.sh            # writes apps/totem-ui/dist/
apps/totem-ui/web/build.sh /some/dir  # or anywhere else
```

`dist/` is plain static files: `index.html`, `app.js`, `app_bg.wasm`, `snippets/`, the icon and
the Inter font faces. Any static file server works, as long as it serves `.wasm` as
`application/wasm`:

```sh
python3 -m http.server 8000 -d apps/totem-ui/dist
```

## Connecting

The web app talks to the hub at the address it was loaded from, so serve it from the hub
itself. The first time, open the sign-in link that `totemd token` prints
(`http://<hub address>/#token=<token>`): the app reads the token once, keeps it in the browser's
local storage and removes it from the address bar. Without a token it shows the Connect screen,
where the token can be pasted, or where a demo home with sample devices can be explored.

Browsers without WebGPU draw the app on the CPU instead; it still works, a little slower.

## Checking against a real hub

`real-hub-check.sh` builds the hub and this web app, starts `totemd` in a fresh temporary home
on a free port with `ui_dir` pointing at the build, and drives the app in headless Chrome the
way a person would: through the controls Rune mirrors into the page, with real mouse and key
events.

```sh
apps/totem-ui/web/real-hub-check.sh                 # screenshots in apps/totem-ui/target/real-hub-check/
apps/totem-ui/web/real-hub-check.sh /some/folder    # or anywhere else
SKIP_BUILD=1 apps/totem-ui/web/real-hub-check.sh    # reuse the last builds
CHROME=/path/to/chrome apps/totem-ui/web/real-hub-check.sh
```

It needs Node 22 or later and a Chrome, Chromium or `chrome-headless-shell` binary (found on its
own in the Playwright cache or the usual install places when `CHROME` is unset). Each step saves
a numbered screenshot and checks what the app says, and the hub's own answers beside it:

1. The loading cover is dark; signing in with the `#token=` link works and leaves the address bar.
2. Settings > Integrations lists what the hub runs, in words (Working, Not working, Turned off).
3. The picker comes from the hub's catalog; entries only the hub's config file can set up sit
   together under the hub's reason, with no file names as labels.
4. Sunrise and sunset, then Weather, are added by form and show as Working.
5. Turn off and Turn on change the hub's status; Change settings saves a new latitude that the
   hub reads back; Remove takes two presses and the hub forgets it.
6. Apple Home is added with no form and shows the hub's pairing code and QR.
7. MQTT with an address outside the home network shows the hub's sentence under that field.
8. A Hue pairing with no bridge shows the step, then the hub's failure sentence and Try again.
9. Shelly is added with two devices through the group form (Add another device). The second
   address is outside the home network, so the hub's sentence lands under that device's address;
   once fixed it is added. Neither device answers, so the row reads Not working with the hub's
   own reason. Changing one device's address keeps the other's saved password (read back from
   the hub), and Remove takes Shelly's settings with it.
10. Insteon's modem select lists the serial ports the hub sees, or says it sees none, with Look
    again.
11. A Lutron pairing reaches its "Press the pairing button" step, then is cancelled.
12. Choosing the light appearance is kept: the next load's cover is light from its first paint.
13. An approval known only from `GET /v1/approvals` (as after a reconnect) says what will change
    on Home and on its card, and Allow sends the hub's correlation and fingerprint. A fresh hub
    has no device a member's request would need approval for, so this step (`check/approvals.mjs`)
    plays the hub with the documented answers, against the same build.

The script exits non-zero at the first step that does not look right, with the app's text, the
browser console and the end of the hub log. The pieces are `check/cdp.mjs` (a small DevTools
Protocol driver), `check/real-hub.mjs` (steps 1 to 12) and `check/approvals.mjs` (step 13).
