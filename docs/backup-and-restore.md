# Backup and restore

`wrathd backup` writes one encrypted file with everything you need to rebuild your hub:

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
mkdir -p ~/wrath-backups
wrathd backup create --passphrase-stdin --output ~/wrath-backups/home-2026-12-03.wrathbak
```

Type the passphrase (at least 12 characters), press Enter, then Ctrl+D.

```text
Backup saved to ~/wrath-backups/home-2026-12-03.wrathbak
  Contains: configuration, rooms, devices, 3 routines, vault, 2 key files
```

You can make a backup while the hub runs. To use a passphrase from the environment instead,
set `WRATH_BACKUP_PASSPHRASE` and leave out `--passphrase-stdin`.

A backup never writes over a file that is already there: give each backup its own name, as
above. To replace an older backup on purpose, add `--replace`; the new backup is written in full
before the old one is removed, so a failed backup leaves the old one as it was.

Copy backups to another computer or drive. A backup on the same disk as the hub does not survive
that disk failing.

With the service install, run the commands as the hub's user:

```sh
sudo -u wrath wrathd backup create --config /etc/wrath/wrath.toml --passphrase-stdin --output /var/lib/wrath/backups/home.wrathbak
```

With Docker:

```sh
docker compose exec -T wrath wrathd backup create --passphrase-stdin --output /var/lib/wrath/backups/home.wrathbak
docker compose cp wrath:/var/lib/wrath/backups/home.wrathbak .
```

## List and check backups

```sh
wrathd backup list --dir ~/wrath-backups
wrathd backup verify --passphrase-stdin --archive ~/wrath-backups/home-2026-12-03.wrathbak
```

`list` shows files ending in `.wrathbak`, newest first. `verify` opens the backup with the
passphrase and checks that nothing is damaged, without changing anything.

## Restore

Restoring writes the backup's files into an empty folder. You then put them in place. The hub
must be stopped: `restore` refuses while a hub is running with the same data folder.

1. Stop the hub.

2. Unpack the backup into a new folder:

   ```sh
   wrathd backup restore --passphrase-stdin --archive ~/wrath-backups/home-2026-12-03.wrathbak --target-dir ~/wrath-restore
   ```

   The folder must be empty or not exist yet. If it already has files, `restore` lists them
   and stops without changing anything; add `--replace` to write the backup's files over them.

   The restored folder has the hub's data layout. With the default paths, look for these
   files if they were in the backup:

   - `wrath.toml`, `state.db`, `vault.bin`, `vault.key` and `access-token` at the top level.
   - `helpers.json`, `energy.json`, `homekit-pairings.json` and
     `homekit-controller-pairings.json` at the top level too.
   - `config/rooms.toml` for rooms and device names, `config/home.toml` for home settings
     and `config/flows/` for routines, each with its original file name.
   - `integrations/<id>.toml` for each integration added from the app.

   `keys/` holds a compatibility copy of `vault.key` and any unrecognized keys.
   You can leave it in place.

   A restore either completes or changes nothing. It opens and checks the backup first, then
   builds the restored folder beside the target (with a copy of any files of yours already
   there), reads every file back, and only then swaps it in. If anything fails on the way, the
   target is left exactly as it was, and a target that did not exist is not created. A new
   folder is readable by you only.

   A restore that is stopped part way (killed, or the machine lost power) can leave its
   half-built folder beside the target, named `.<target>.restoring.<numbers>`. The next restore
   into the same folder removes those, and `wrathd check` lists any it finds beside the hub's
   data folder with how much they hold.

3. Check `~/wrath-restore/wrath.toml` before moving anything. `restore` leaves the paths
   in this file unchanged. Set `[daemon] data_dir` to the final data folder on this
   computer. For the example below, run `echo "$HOME/.local/share/wrath"` to see the
   full path. Check custom paths too, including `[config] root`. Files inside the original
   data folder keep their relative locations. Files configured outside it go to their
   default locations inside the restored folder. Update their settings to match.
   Relative paths in `wrath.toml` resolve from its final location.

4. Move the whole restored folder into place, then put `wrath.toml` where the hub reads
   it. For the default per-user paths, these commands save the previous data and
   configuration in `~/.local/share/wrath.before-restore` first. If that folder already
   exists, choose a new name for `before`.

   ```sh
   (
     set -e
     test -f "$HOME/wrath-restore/wrath.toml"
     data="$HOME/.local/share/wrath"
     config="$HOME/.config/wrath/wrath.toml"
     before="$data.before-restore"
     mkdir -p "$HOME/.local/share" "$HOME/.config/wrath"
     mkdir -m 700 "$before"
     if [ -e "$data" ]; then mv "$data" "$before/data"; fi
     if [ -e "$config" ]; then mv "$config" "$before/wrath.toml"; fi
     mv "$HOME/wrath-restore" "$data"
     mv "$data/wrath.toml" "$config"
   )
   ```

5. Run `wrathd check --config ~/.config/wrath/wrath.toml`. If it passes, start the hub
   and check your rooms, integrations and routines in the app. If the backup included
   `access-token`, the app stays signed in.

Keep `~/.local/share/wrath.before-restore` until you have confirmed everything works
and saved any files you still need from it, such as earlier backups.

## Backups from the app or a routine

The `[backup]` section lets apps and routines create and check backups through the API, and
prunes old ones. See [configuration.md](configuration.md#backups).
