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
