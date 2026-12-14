# Install as a service (Linux with systemd)

`deploy/install.sh` installs `wrathd` as a systemd service that starts at boot. It requires a
Linux machine with systemd, `useradd`, and `runuser` (Debian, Ubuntu, Fedora, Raspberry Pi OS).

## Prepare binaries and web app

Either extract a Linux release archive from
[GitHub Releases](https://github.com/anomalyco/wrath/releases/latest) into a folder (for example
`<extracted>`), or build from source at the top of the repository (see [Install](install.md)):

```sh
cargo build --release --locked -p wrath-daemon -p wrath-cli
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.130
apps/wrath-ui/web/build.sh
```

## Install

From a source build:

```sh
sudo deploy/install.sh
```

From an extracted release archive (point the script at its `bin` and `share/wrath/ui` folders):

```sh
sudo WRATH_BIN_DIR=<extracted>/bin WRATH_UI_DIR=<extracted>/share/wrath/ui deploy/install.sh
```

The script:

- creates a system user and group `wrath`,
- installs `wrathd` and `wrath` to `/usr/local/bin` and the web app to `/usr/local/share/wrath/ui`,
- writes `/etc/wrath/wrath.toml` from `deploy/systemd/wrath.toml` if none exists,
- installs `/etc/systemd/system/wrath.service`, runs `wrathd check`, and starts the service.

Data lives in `/var/lib/wrath`, and the hub binds `127.0.0.1:8787` with no environment variables.

## Sign in

```sh
sudo -u wrath wrathd token --config /etc/wrath/wrath.toml
```

Open the link on the same machine. To reach the app from other LAN devices, set
`bind_addr = "0.0.0.0:8787"` in `/etc/wrath/wrath.toml`, validate, and restart:

```sh
sudo -u wrath wrathd check --config /etc/wrath/wrath.toml
sudo systemctl restart wrath
```

Replace `127.0.0.1` in the sign-in link with the hub's LAN address when signing in from another
device.

## Day to day

- Status: `systemctl status wrath`
- Logs: `journalctl -u wrath -f`
- After editing `/etc/wrath/wrath.toml`: `sudo systemctl restart wrath`

## The service is locked down

The unit runs as user `wrath` with a read-only filesystem, no home-directory access, no device
nodes, and write access limited to `/var/lib/wrath`. Two integrations need extra device access:

- **Insteon** (USB modem): add a drop-in with `sudo systemctl edit wrath`:

  ```ini
  [Service]
  PrivateDevices=no
  PrivateUsers=no
  DeviceAllow=/dev/ttyUSB0 rw
  SupplementaryGroups=dialout
  ```

- **Bluetooth sensors** (local radio): grant equivalent device access in a drop-in.

Drop-ins created with `systemctl edit` survive upgrades.

On a configuration error (exit code `2`), systemd does not restart the unit. Run
`sudo -u wrath wrathd check --config /etc/wrath/wrath.toml` to see the problem.

## Upgrade

Update the binaries and web app, then re-run `sudo deploy/install.sh` (passing `WRATH_BIN_DIR`
and `WRATH_UI_DIR` as above when installing from a release archive). Your configuration and
`/var/lib/wrath` data are preserved.

## Remove

See [Uninstall](uninstall.md).
