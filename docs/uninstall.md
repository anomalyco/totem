# Uninstall

Removing Wrath does not touch your devices: lights, locks and sensors keep working with their own
apps and switches.

Make a backup first if you might come back ([Backup and restore](backup-and-restore.md)).

## Installer script

Stop the hub (Ctrl+C). If it starts at login on a Mac, run
`~/.wrath/deploy/macos/start-at-login.sh --remove` instead. Then remove the self-contained
install directory:

```sh
rm -rf ~/.wrath
```

If you also installed `Wrath.app` with `--app`, remove `/Applications/Wrath.app` (or
`~/Applications/Wrath.app`). You can also remove the `# wrath` `PATH` entry from your shell
config file (`~/.zshrc`, `~/.bashrc`, `~/.config/fish/config.fish`, or `~/.profile`).

Your configuration (`~/.config/wrath`) and data (`~/.local/share/wrath`) stay until you delete
them:

```sh
rm -rf ~/.config/wrath ~/.local/share/wrath
```

This deletes your devices, routines, vault and access token permanently.

## Installed from source

```sh
cargo uninstall wrath-daemon
cargo uninstall wrath-cli
cargo uninstall wrath-mcp
rm -rf "${CARGO_HOME:-$HOME/.cargo}/share/wrath"
```

## Service install

```sh
sudo deploy/uninstall.sh
```

It stops and removes the service, the programs and the web app, and keeps `/etc/wrath` and
`/var/lib/wrath`. To delete those and the `wrath` user as well:

```sh
sudo deploy/uninstall.sh --purge
```

## Docker

```sh
docker compose down
docker image rm ghcr.io/anomalyco/wrath
```

Your data stays in the `wrath-data` volume. To delete it:

```sh
docker volume rm wrath_wrath-data
```

Compose names the volume after the project folder; `docker volume ls` shows the exact name.

## Apple Home

If you paired the hub with Apple Home, remove the bridge in the Home app: open its settings and
choose **Remove Accessory**.
