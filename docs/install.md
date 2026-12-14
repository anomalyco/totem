# Install

Install the hub (`wrathd`), CLI (`wrath`), MCP server (`wrath-mcp`), and web app on macOS or
Linux.

## Installer script

Run the installer on macOS or Linux to install Wrath into `~/.wrath`:

```sh
curl -fsSL https://raw.githubusercontent.com/anomalyco/wrath/dev/install | bash
```

The script detects your OS and architecture (including Apple Silicon under Rosetta), verifies the
download's byte size and SHA-256 checksum against the release manifest, swaps the self-contained
`~/.wrath` folder into place atomically, and adds `~/.wrath/bin` to your shell `PATH`. The
folder holds `bin/{wrathd,wrath,wrath-mcp}`, the web app in `share/wrath/ui`, and `deploy/`
helpers, so `wrathd` finds the web app automatically with no extra configuration.

Common options (pass after `bash -s --`):

- `--channel stable|beta|dev`: pick a release channel (defaults to `dev` while experimental; `latest` aliases `stable`).
- `--app`: on Apple Silicon Macs (`macos-arm64`), also download, verify, and install signed `Wrath.app`.
- `--version <version>`: install a specific GitHub Release version and verify it against `SHA256SUMS`.
- `--archive <path>`: install from a local release tarball without network access.
- `--no-modify-path`: skip updating `.zshrc`, `.bashrc`, `config.fish`, or `.profile`.

Set `WRATH_INSTALL_DIR` to install somewhere other than `~/.wrath`.

## Start the hub

```sh
wrathd
```

The first start creates a configuration file, data folder, access token, and vault key, and prints
their paths. Continue with [First run and signing in](first-run.md).

Press Ctrl+C to stop the hub cleanly (`Wrath stopped`).

## Keep it running

`wrathd` runs in the foreground by default. To keep it running automatically:

- On Linux, [install it as a systemd service](install-systemd.md).
- On any machine with Docker, [run it in a container](install-docker.md).
- On macOS, [start it at login](start-at-login-mac.md).

## Build from source

To build from source instead, you need [Rust](https://rustup.rs) (`rustup` installs the pinned
toolchain automatically), `git`, a C compiler (Xcode command line tools on macOS, `build-essential`
on Debian/Ubuntu), `python3`, and about 5 GB of free disk space:

```sh
git clone https://github.com/anomalyco/wrath.git && cd wrath
cargo install --locked --path crates/wrath-daemon
cargo install --locked --path crates/wrath-cli
cargo install --locked --path crates/wrath-mcp
```

This installs `wrathd`, `wrath`, and `wrath-mcp` into `~/.cargo/bin`.

### Add the web app

When building from source, build the static web bundle once into `share/wrath/ui` next to
`wrathd`:

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.130
apps/wrath-ui/web/build.sh "${CARGO_HOME:-$HOME/.cargo}/share/wrath/ui"
```

You can also place the web app anywhere else and set `ui_dir` under `[daemon]` in `wrath.toml`
(see [Configuration reference](configuration.md)).

## The macOS app

`Wrath.app` runs the same app in a native window. On Apple Silicon Macs, install the signed and
notarized app alongside the hub:

```sh
curl -fsSL https://raw.githubusercontent.com/anomalyco/wrath/dev/install | bash -s -- --app
```

To build it from source instead:

```sh
apps/wrath-ui/macos/bundle.sh
open apps/wrath-ui/target/macos/Wrath.app
```

See [The app](app.md#the-macos-app) for installation paths and sign-in.
