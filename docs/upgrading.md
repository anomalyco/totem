# Upgrading

What changed in each version is listed in [CHANGELOG.md](../CHANGELOG.md).

## Before you upgrade

Create and verify an encrypted backup first:

```sh
totemd backup create --passphrase-stdin --output ~/totem-backups/before-upgrade.totembak
totemd backup verify --passphrase-stdin --archive ~/totem-backups/before-upgrade.totembak
```

The hub's data files carry no schema version marker, so a backup is how you roll back cleanly.

## From a release archive

Download and extract the new archive from
[GitHub Releases](https://github.com/anomalyco/totem/releases/latest) over your install prefix:

```sh
mkdir -p ~/.local && curl -fsSL https://github.com/anomalyco/totem/releases/latest/download/totem-$(uname -s | tr A-Z a-z)-$(uname -m).tar.gz | tar -xz -C ~/.local
```

Restart `totemd` and reload the app in your browser.

## Docker

```sh
docker compose pull
docker compose up -d
```

The `totem-data` volume is kept.

## Service install

From a source build, rebuild the binaries and web app and re-run `sudo deploy/install.sh`. From a
Linux release archive, extract it and pass its `bin` and `share/totem/ui` folders:

```sh
sudo TOTEM_BIN_DIR=<extracted>/bin TOTEM_UI_DIR=<extracted>/share/totem/ui deploy/install.sh
```

The script replaces the binaries and web app, keeps `/etc/totem/totem.toml` and `/var/lib/totem`,
validates the configuration, and restarts the hub.

## From source

```sh
cd totem
git pull
cargo install --locked --path crates/totem-daemon
cargo install --locked --path crates/totem-cli
cargo install --locked --path crates/totem-mcp
apps/totem-ui/web/build.sh "${CARGO_HOME:-$HOME/.cargo}/share/totem/ui"
```

Stop and restart `totemd`, then reload the app in your browser.

## After upgrading

Run `totemd check`. If a new version changed or removed a setting, `totemd check` names the
section, key, and fix.

## Going back

Reinstall the previous release (or `git checkout <previous commit>` and rebuild), then restore
your backup ([Backup and restore](backup-and-restore.md#restore)).
