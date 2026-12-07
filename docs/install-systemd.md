# Install as a service (Linux with systemd)

`deploy/install.sh` installs `totemd` as a systemd service that starts at boot. It requires a
Linux machine with systemd, `useradd`, and `runuser` (Debian, Ubuntu, Fedora, Raspberry Pi OS).

## Prepare binaries and web app

Either extract a Linux release archive from
[GitHub Releases](https://github.com/anomalyco/totem/releases/latest) into a folder (for example
`<extracted>`), or build from source at the top of the repository (see [Install](install.md)):

```sh
cargo build --release --locked -p totem-daemon -p totem-cli
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.130
apps/totem-ui/web/build.sh
```

## Install

From a source build:

```sh
sudo deploy/install.sh
```

From an extracted release archive (point the script at its `bin` and `share/totem/ui` folders):

```sh
sudo TOTEM_BIN_DIR=<extracted>/bin TOTEM_UI_DIR=<extracted>/share/totem/ui deploy/install.sh
```

The script:

- creates a system user and group `totem`,
- installs `totemd` and `totem` to `/usr/local/bin` and the web app to `/usr/local/share/totem/ui`,
- writes `/etc/totem/totem.toml` from `deploy/systemd/totem.toml` if none exists,
- installs `/etc/systemd/system/totem.service`, runs `totemd check`, and starts the service.

Data lives in `/var/lib/totem`, and the hub binds `127.0.0.1:8787` with no environment variables.

## Sign in

```sh
sudo -u totem totemd token --config /etc/totem/totem.toml
```

Open the link on the same machine. To reach the app from other LAN devices, set
`bind_addr = "0.0.0.0:8787"` in `/etc/totem/totem.toml`, validate, and restart:

```sh
sudo -u totem totemd check --config /etc/totem/totem.toml
sudo systemctl restart totem
```

Replace `127.0.0.1` in the sign-in link with the hub's LAN address when signing in from another
device.

## Day to day

- Status: `systemctl status totem`
- Logs: `journalctl -u totem -f`
- After editing `/etc/totem/totem.toml`: `sudo systemctl restart totem`

## The service is locked down

The unit runs as user `totem` with a read-only filesystem, no home-directory access, no device
nodes, and write access limited to `/var/lib/totem`. Two integrations need extra device access:

- **Insteon** (USB modem): add a drop-in with `sudo systemctl edit totem`:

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
`sudo -u totem totemd check --config /etc/totem/totem.toml` to see the problem.

## Upgrade

Update the binaries and web app, then re-run `sudo deploy/install.sh` (passing `TOTEM_BIN_DIR`
and `TOTEM_UI_DIR` as above when installing from a release archive). Your configuration and
`/var/lib/totem` data are preserved.

## Remove

See [Uninstall](uninstall.md).
