# Upgrading

Totem is at version 0.1.0 and has no release packages. You upgrade by building a newer version
from the repository. What changed is in [CHANGELOG.md](../CHANGELOG.md).

## Before you upgrade

Make a backup and check it opens:

```sh
totemd backup create --passphrase-stdin --output ~/totem-backups/before-upgrade.totembak
totemd backup verify --passphrase-stdin --archive ~/totem-backups/before-upgrade.totembak
```

The hub's data files carry no version marker, so a newer hub cannot tell you whether it
understands an older data folder. The backup is how you go back.

## From source

```sh
cd totem
git pull
cargo install --locked --path crates/totem-daemon
cargo install --locked --path crates/totem-cli
apps/totem-ui/web/build.sh "${CARGO_HOME:-$HOME/.cargo}/share/totem/ui"
```

Then stop the hub and start it again. Reload the app in your browser so it picks up the new web
app.

If `build.sh` says it needs a different `wasm-bindgen` version, install the version it names.

## Service install

```sh
cd totem
git pull
cargo build --release --locked -p totem-daemon -p totem-cli
apps/totem-ui/web/build.sh
sudo deploy/install.sh
```

The script replaces the programs and the web app, keeps `/etc/totem/totem.toml` and
`/var/lib/totem`, checks the configuration and restarts the hub.

## Docker

```sh
cd totem
git pull
docker compose up -d --build
```

The `totem-data` volume is kept.

## After upgrading

Run `totemd check`. A new version may refuse a setting it no longer knows; the message names
the section, the setting and the fix.

## Going back

Build the previous version (`git checkout <previous commit>`), install it as above, and restore
the backup you made before upgrading ([Backup and restore](backup-and-restore.md#restore)).
