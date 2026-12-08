# Uninstall

Removing Totem does not touch your devices: lights, locks and sensors keep working with their own
apps and switches.

Make a backup first if you might come back ([Backup and restore](backup-and-restore.md)).

## Installer script

Stop the hub (Ctrl+C). If it starts at login on a Mac, run
`~/.totem/deploy/macos/start-at-login.sh --remove` instead. Then remove the self-contained
install directory:

```sh
rm -rf ~/.totem
```

If you also installed `Totem.app` with `--app`, remove `/Applications/Totem.app` (or
`~/Applications/Totem.app`). You can also remove the `# totem` `PATH` entry from your shell
config file (`~/.zshrc`, `~/.bashrc`, `~/.config/fish/config.fish`, or `~/.profile`).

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
