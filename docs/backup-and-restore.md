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

   The folder then holds `wrath.toml`, `state.db`, `vault.bin`, `rooms.toml` with your rooms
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
   into the same folder removes those, and `wrathd check` lists any it finds beside the hub's
   data folder with how much they hold.

3. The restored folder is not a hub's data folder yet: its `wrath.toml` still names the data
   folder of the hub the backup was made on, and `restore` ends by saying so. Move your current
   data folder aside and put the restored files in a fresh one. With the default locations:

   ```sh
   mv ~/.local/share/wrath ~/.local/share/wrath.before-restore
   mkdir -m 700 ~/.local/share/wrath ~/.local/share/wrath/integrations ~/.local/share/wrath/config
   [ -e ~/wrath-restore/rooms.toml ] && cp ~/wrath-restore/rooms.toml ~/.local/share/wrath/config/
   cp ~/wrath-restore/state.db ~/wrath-restore/vault.bin ~/wrath-restore/keys/vault.key ~/wrath-restore/keys/access-token ~/.local/share/wrath/
   for f in ~/wrath-restore/keys/integration-*.toml; do [ -e "$f" ] && cp "$f" ~/.local/share/wrath/integrations/"${f#*/keys/integration-}"; done
   for f in ~/wrath-restore/keys/helpers.json ~/wrath-restore/keys/homekit-controller-pairings.json; do [ -e "$f" ] && cp "$f" ~/.local/share/wrath/; done
   [ -e ~/wrath-restore/keys/config-home.toml ] && cp ~/wrath-restore/keys/config-home.toml ~/.local/share/wrath/config/home.toml
   mkdir -m 700 ~/.local/share/wrath/config/flows
   for f in ~/wrath-restore/keys/config-flow-*.toml; do [ -e "$f" ] && cp "$f" ~/.local/share/wrath/config/flows/"${f#*/keys/config-flow-}"; done
   cp ~/wrath-restore/wrath.toml ~/.config/wrath/wrath.toml
   ```

   The loop puts each integration you added from the app back in the data folder's
   `integrations/` folder, as `<name>.toml`. `rooms.toml`, `config-home.toml` (as `home.toml`)
   and each `config-flow-<name>.toml` (as `flows/<name>.toml`) go in the data folder's
   `config/` folder, or in the folder set in `[config] root`.

   If there is a `homekit-pairings.json`, copy it into the data folder too. On a different
   computer, check that `data_dir` and the other file names in the restored `wrath.toml` match
   the new machine.

4. Run `wrathd check`, then start the hub. Your devices, integrations, routines and sign-in are
   back. The
   access token is the same as before, so the app stays signed in.

When everything works, delete `~/.local/share/wrath.before-restore` and `~/wrath-restore`.

## Backups from the app or a routine

The `[backup]` section lets apps and routines create and check backups through the API, and
prunes old ones. See [configuration.md](configuration.md#backups).
