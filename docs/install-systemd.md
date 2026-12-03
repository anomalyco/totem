# Install as a service (Linux with systemd)

`deploy/install.sh` installs the hub as a service that starts at boot. It needs a Linux machine
with systemd and the standard `useradd` and `runuser` tools, which Debian, Ubuntu, Fedora and
Raspberry Pi OS all have.

## Build

As your normal user, from the top of the repository (see [Install from source](install.md) for
what you need):

```sh
cargo build --release --locked -p totem-daemon -p totem-cli
rustup target add wasm32-unknown-unknown
cargo install --locked wasm-bindgen-cli --version 0.2.130
apps/totem-ui/web/build.sh
```

## Install

```sh
sudo deploy/install.sh
```

The script:

- creates a system user and group called `totem`,
- installs `totemd` and `totem` in `/usr/local/bin` and the web app in
  `/usr/local/share/totem/ui`,
- writes `/etc/totem/totem.toml` from `deploy/systemd/totem.toml`, unless you already have one,
- installs `/etc/systemd/system/totem.service`, checks the configuration, and starts the hub.

The hub keeps its data in `/var/lib/totem`, listens on `127.0.0.1:8787` and needs no
environment variables.

## Sign in

```sh
sudo -u totem totemd token --config /etc/totem/totem.toml
```

Open the link on the same machine. To use the app from other devices, change `bind_addr` to
`"0.0.0.0:8787"` in `/etc/totem/totem.toml`, then:

```sh
sudo -u totem totemd check --config /etc/totem/totem.toml
sudo systemctl restart totem
```

The sign-in link always names `127.0.0.1`. On another device, replace it with the hub's address
on your network.

## Day to day

- Status: `systemctl status totem`
- Logs: `journalctl -u totem -f`
- After you edit `/etc/totem/totem.toml`: `sudo systemctl restart totem`

## The service is locked down

The unit runs the hub as `totem` with a read-only system, no access to home folders, no
devices and no extra privileges. It may write only `/var/lib/totem`. Two integrations need
more:

- **Insteon** talks to a USB modem. Allow it with a drop-in:

  ```sh
  sudo systemctl edit totem
  ```

  and add:

  ```ini
  [Service]
  PrivateDevices=no
  PrivateUsers=no
  DeviceAllow=/dev/ttyUSB0 rw
  SupplementaryGroups=dialout
  ```

- **Bluetooth sensors** that use a radio on this machine need similar device access.

Settings you add with `systemctl edit` survive upgrades.

If a configuration error stops the hub (exit code 2), systemd does not keep restarting it. Run
`sudo -u totem totemd check --config /etc/totem/totem.toml` to see the problem.

## Upgrade

Pull, build again as above, and run `sudo deploy/install.sh` again. It replaces the programs and
the web app and keeps your configuration and data.

## Remove

See [Uninstall](uninstall.md).
