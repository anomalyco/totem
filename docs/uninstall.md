# Uninstall

Removing Totem does not touch your devices: lights, locks and sensors keep working with their own
apps and switches.

Make a backup first if you might come back ([Backup and restore](backup-and-restore.md)).

## Release archive

Stop the hub (Ctrl+C). If it starts at login on a Mac, run `deploy/macos/start-at-login.sh --remove`
instead. Then remove the binaries and web app from your install prefix:

```sh
rm -f ~/.local/bin/totemd ~/.local/bin/totem ~/.local/bin/totem-mcp
rm -rf ~/.local/share/totem/ui
```

Your configuration (`~/.config/totem`) and data (`~/.local/share/totem`) stay until you delete
them:

```sh
rm -rf ~/.config/totem ~/.local/share/totem
```

This deletes your devices, routines, vault and access token permanently.

## Installed from source

```sh
cargo uninstall totem-daemon
cargo uninstall totem-cli
cargo uninstall totem-mcp
rm -rf "${CARGO_HOME:-$HOME/.cargo}/share/totem"
```

## Service install

```sh
sudo deploy/uninstall.sh
```

It stops and removes the service, the programs and the web app, and keeps `/etc/totem` and
`/var/lib/totem`. To delete those and the `totem` user as well:

```sh
sudo deploy/uninstall.sh --purge
```

## Docker

```sh
docker compose down
docker image rm ghcr.io/anomalyco/totem
```

Your data stays in the `totem-data` volume. To delete it:

```sh
docker volume rm totem_totem-data
```

Compose names the volume after the project folder; `docker volume ls` shows the exact name.

## Apple Home

If you paired the hub with Apple Home, remove the bridge in the Home app: open its settings and
choose **Remove Accessory**.
