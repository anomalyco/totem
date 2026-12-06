# Backup and restore

`totemd backup` writes one encrypted file with everything you need to rebuild your hub:

- your configuration file,
- the integrations you added from the app,
- devices, rooms, routines and access tokens for other people and apps,
- the saved state of switches, numbers, counters and timers that live in the hub,
- the vault with your devices' passwords,
- the vault key and the hub's access token,
- the Apple Home pairing, if you use Apple Home.

Activity history is not included: it can be very large, and it starts again empty after a
restore. The lock file a running hub keeps and earlier versions of the home's configuration are
not included either.

The file is locked with a passphrase you choose. Without the passphrase nobody can read it,
including you, so keep the passphrase somewhere safe outside the hub.

## Make a backup

```sh
mkdir -p ~/totem-backups
totemd backup create --passphrase-stdin --output ~/totem-backups/home-2026-12-03.totembak
```

Type the passphrase (at least 12 characters), press Enter, then Ctrl+D.

```text
Backup saved to ~/totem-backups/home-2026-12-03.totembak
  Contains: configuration, rooms, devices, 3 routines, vault, 2 key files
```

You can make a backup while the hub runs. To use a passphrase from the environment instead,
set `TOTEM_BACKUP_PASSPHRASE` and leave out `--passphrase-stdin`.

A backup never writes over a file that is already there: give each backup its own name, as
above. To replace an older backup on purpose, add `--replace`; the new backup is written in full
before the old one is removed, so a failed backup leaves the old one as it was.

Copy backups to another computer or drive. A backup on the same disk as the hub does not survive
that disk failing.

With the service install, run the commands as the hub's user:

```sh
sudo -u totem totemd backup create --config /etc/totem/totem.toml --passphrase-stdin --output /var/lib/totem/backups/home.totembak
```

With Docker:

```sh
docker compose exec -T totem totemd backup create --passphrase-stdin --output /var/lib/totem/backups/home.totembak
docker compose cp totem:/var/lib/totem/backups/home.totembak .
```

## List and check backups

```sh
totemd backup list --dir ~/totem-backups
totemd backup verify --passphrase-stdin --archive ~/totem-backups/home-2026-12-03.totembak
```

`list` shows files ending in `.totembak`, newest first. `verify` opens the backup with the
passphrase and checks that nothing is damaged, without changing anything.

## Restore

Restoring writes the backup's files into an empty folder. You then put them in place. The hub
must be stopped: `restore` refuses while a hub is running with the same data folder.

1. Stop the hub.

2. Unpack the backup into a new folder:

   ```sh
   totemd backup restore --passphrase-stdin --archive ~/totem-backups/home-2026-12-03.totembak --target-dir ~/totem-restore
   ```

   The folder then holds `totem.toml`, `state.db`, `vault.bin`, `rooms.toml` with your rooms
   and device names, the Apple Home pairing if there was one, and `keys/` with `vault.key`,
   `access-token`, one `integration-<name>.toml` for each integration you added from the app,
   and `helpers.json` if you use switches, numbers, counters or timers that live in the hub.

   The folder must be empty or not exist yet. If it already has files, `restore` lists them
   and stops without changing anything; add `--replace` to write the backup's files over them.

   A restore either completes or changes nothing. It opens and checks the backup first, then
   builds the restored folder beside the target (with a copy of any files of yours already
   there), reads every file back, and only then swaps it in. If anything fails on the way, the
   target is left exactly as it was, and a target that did not exist is not created. A new
   folder is readable by you only.

   A restore that is stopped part way (killed, or the machine lost power) can leave its
   half-built folder beside the target, named `.<target>.restoring.<numbers>`. The next restore
   into the same folder removes those, and `totemd check` lists any it finds beside the hub's
   data folder with how much they hold.

3. The restored folder is not a hub's data folder yet: its `totem.toml` still names the data
   folder of the hub the backup was made on, and `restore` ends by saying so. Move your current
   data folder aside and put the restored files in a fresh one. With the default locations:

   ```sh
   mv ~/.local/share/totem ~/.local/share/totem.before-restore
   mkdir -m 700 ~/.local/share/totem ~/.local/share/totem/integrations ~/.local/share/totem/config
   [ -e ~/totem-restore/rooms.toml ] && cp ~/totem-restore/rooms.toml ~/.local/share/totem/config/
   cp ~/totem-restore/state.db ~/totem-restore/vault.bin ~/totem-restore/keys/vault.key ~/totem-restore/keys/access-token ~/.local/share/totem/
   for f in ~/totem-restore/keys/integration-*.toml; do [ -e "$f" ] && cp "$f" ~/.local/share/totem/integrations/"${f#*/keys/integration-}"; done
   for f in ~/totem-restore/keys/helpers.json ~/totem-restore/keys/homekit-controller-pairings.json; do [ -e "$f" ] && cp "$f" ~/.local/share/totem/; done
   [ -e ~/totem-restore/keys/config-home.toml ] && cp ~/totem-restore/keys/config-home.toml ~/.local/share/totem/config/home.toml
   mkdir -m 700 ~/.local/share/totem/config/flows
   for f in ~/totem-restore/keys/config-flow-*.toml; do [ -e "$f" ] && cp "$f" ~/.local/share/totem/config/flows/"${f#*/keys/config-flow-}"; done
   cp ~/totem-restore/totem.toml ~/.config/totem/totem.toml
   ```

   The loop puts each integration you added from the app back in the data folder's
   `integrations/` folder, as `<name>.toml`. `rooms.toml`, `config-home.toml` (as `home.toml`)
   and each `config-flow-<name>.toml` (as `flows/<name>.toml`) go in the data folder's
   `config/` folder, or in the folder set in `[config] root`.

   If there is a `homekit-pairings.json`, copy it into the data folder too. On a different
   computer, check that `data_dir` and the other file names in the restored `totem.toml` match
   the new machine.

4. Run `totemd check`, then start the hub. Your devices, integrations, routines and sign-in are
   back. The
   access token is the same as before, so the app stays signed in.

When everything works, delete `~/.local/share/totem.before-restore` and `~/totem-restore`.

## Backups from the app or a routine

The `[backup]` section lets apps and routines create and check backups through the API, and
prunes old ones. See [configuration.md](configuration.md#backups).
