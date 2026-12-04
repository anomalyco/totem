# Install from source

Totem is built from source today. This page installs the hub (`totemd`), the command-line
tool (`totem`) and the web app on macOS or Linux.

## What you need

- A Mac or a Linux computer that stays on. A small always-on machine is enough.
- [Rust](https://rustup.rs), installed with `rustup`. The repository pins the exact Rust
  version, and `rustup` fetches it the first time you build.
- `git`, a C compiler (Xcode command line tools on macOS, `build-essential` on Debian and
  Ubuntu) and `python3`, which the web app build uses.
- About 5 GB of free disk space for the build.

## Build and install

```sh
git clone https://github.com/anomalyco/totem.git && cd totem
cargo install --locked --path crates/totem-daemon
cargo install --locked --path crates/totem-cli
```

This puts `totemd` and `totem` in `~/.cargo/bin`, which `rustup` adds to your `PATH`.

## Add the web app

The hub serves the app to your browser. Build it once:

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.130
apps/totem-ui/web/build.sh "${CARGO_HOME:-$HOME/.cargo}/share/totem/ui"
```

The hub looks for the web app in `share/totem/ui` next to the folder that holds `totemd`, so
this location needs no configuration. The `wasm-bindgen-cli` version must match the one the app
was built with; `build.sh` tells you the right version if it differs.

You can put the web app anywhere else and point the hub at it with `ui_dir` under `[daemon]`
in the configuration (see [configuration.md](configuration.md)).

## Start the hub

```sh
totemd
```

The first start creates a configuration file, a data folder, an access token and a vault key,
and says where it put them. Continue with [First run and signing in](first-run.md).

To stop the hub, press Ctrl+C. It finishes what it is doing and says `Totem stopped`.

## Keep it running

`totemd` runs in the terminal you started it from. To start it at boot:

- On Linux, [install it as a service](install-systemd.md).
- On any machine with Docker, [run it in a container](install-docker.md).
- On macOS, keep the terminal open. Totem has no Mac installer or login item.

## The macOS app

The macOS app is the same app as the web app, in its own window. Build `Totem.app` and open it:

```sh
apps/totem-ui/macos/bundle.sh
open apps/totem-ui/target/macos/Totem.app
```

See [The app](app.md#the-macos-app) for where to put it and how to connect it to your hub.
