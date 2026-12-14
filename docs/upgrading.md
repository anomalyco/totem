# Upgrading

What changed in each version is listed in [CHANGELOG.md](../CHANGELOG.md).

## Before you upgrade

Create and verify an encrypted backup first:

```sh
wrathd backup create --passphrase-stdin --output ~/wrath-backups/before-upgrade.wrathbak
wrathd backup verify --passphrase-stdin --archive ~/wrath-backups/before-upgrade.wrathbak
```

The hub's data files carry no schema version marker, so a backup is how you roll back cleanly.

## Installer script

Re-run the installer to download, verify, and atomically replace `~/.wrath` with the latest
release:

```sh
curl -fsSL https://raw.githubusercontent.com/anomalyco/wrath/dev/install | bash
```

Pass `--app` on Apple Silicon Macs to update `Wrath.app` at the same time, or
`--channel stable|beta|dev` to switch channels. Restart `wrathd` and reload the app in your
browser.

## Docker

```sh
docker compose pull
docker compose up -d
```

The `wrath-data` volume is kept.

## Service install

From a source build, rebuild the binaries and web app and re-run `sudo deploy/install.sh`. From a
Linux release archive, extract it and pass its `bin` and `share/wrath/ui` folders:

```sh
sudo WRATH_BIN_DIR=<extracted>/bin WRATH_UI_DIR=<extracted>/share/wrath/ui deploy/install.sh
```

The script replaces the binaries and web app, keeps `/etc/wrath/wrath.toml` and `/var/lib/wrath`,
validates the configuration, and restarts the hub.

## From source

```sh
cd wrath
git pull
cargo install --locked --path crates/wrath-daemon
cargo install --locked --path crates/wrath-cli
cargo install --locked --path crates/wrath-mcp
apps/wrath-ui/web/build.sh "${CARGO_HOME:-$HOME/.cargo}/share/wrath/ui"
```

Stop and restart `wrathd`, then reload the app in your browser.

## After upgrading

Run `wrathd check`. If a new version changed or removed a setting, `wrathd check` names the
section, key, and fix.

## Going back

Reinstall the previous release (or `git checkout <previous commit>` and rebuild), then restore
your backup ([Backup and restore](backup-and-restore.md#restore)).
